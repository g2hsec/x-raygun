"""Frida 세션 서비스 HookService (DESIGN §4): 상태 기계(idle → connecting → waiting/spawned/attached → detached/error), 기기·프로세스 선택,
스크립트 순차 로드(load_budget·resume_grace), 메시지 수집·정리(mask_mode)·버퍼·증적, 재부착·크래시 처리, 복원, 명령 직렬화, 상태 발행.

스레드 규칙 (§4.9): 서비스는 엔진 루프에서 산다. frida.aio 콜백은 루프 스레드에서 오고(드라이버가 보장) 핸들러는 동기·비차단 작업만 한다
(브리지 응답 post → 해석 → 정리(mask_event) → 버퍼 → WS 배치 → 라우팅). 플러그인(워커 스레드)은 status/snapshot/events/ensure_loaded/
resolve_scripts 만 호출하며 모두 잠금으로 보호되거나 루프로 넘긴다. 콜백 안에서 frida 를 기다리는 일은 없다.

시간은 clock(now()=epoch 초, monotonic()) 과 sleep(비동기) 으로 주입할 수 있어 테스트가 실시간 대기 없이 상태 기계를 돈다.

워커 스레드(카탈로그 준비·재검사의 asyncio.to_thread, 플러그인)에서 불린 _log/_publish/_spawn 은 루프 스레드로 넘긴다. runtimes 사전은
쓰기 시 사본을 만들어 통째로 바꾸므로(copy-on-write) 어느 스레드에서 순회해도 크기 변경 오류가 나지 않는다.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import copy
import hashlib
import inspect
import itertools
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Iterable, NamedTuple

from .bridges import BRIDGE_GLOBALS, GLOBAL_TO_BRIDGE, BridgeBundles, assemble_source, bridge_names_for, script_resource_name
from .driver import FridaDriver, FridaUnavailable, exception_name
from .bridges import HOOKS_RELEASED_TYPE, HOOKS_STARTED_TYPE, LOAD_BRIDGE_TYPE, RELEASE_HOOKS_TYPE
from ..models import escape_controls
from .protocol import (DROPPED_TYPE, FILES_MAX_BYTES, HOOK_EVENT_RATE, HOOK_SESSIONS_KEEP, JSONL_MAX_BYTES, INIT_POST_TYPE, SCHEMA, SKEW_WARN_MS, TEXT_MIME_RX,
                       TEXT_UNSAFE_RX, BufferSet, BufferSnapshot, HookEvent, RateGate, Router, SessionSignals, SessionWriter, compute_skew_ms,
                       evidence_session_id, file_evidence_sessions, has_file_evidence, is_session_id, iter_jsonl_events, list_sessions,
                       mask_event, mask_text, parse_message, payload_dropped, prune_sessions, read_session_info, referenced_sessions, replay_session,
                       session_age_hours, session_dir, session_id_for, session_started, unique_session_id)
from .scripts import (LINT_RULES_VERSION, ScriptMeta, LintIssue, LintResult, LintCache, builtin_catalog, builtin_names, complete_platform_suffix,
                      count_issues, frida_requirement_ok, lint_result, lint_script, load_script_file, resolve_ref, scan_scripts)


class HookState(str, Enum):
    IDLE = "idle"
    CONNECTING = "connecting"
    WAITING = "waiting"
    SPAWNED = "spawned"
    ATTACHED = "attached"
    DETACHED = "detached"
    ERROR = "error"


# idle 라벨은 '미부착' (부착 전 또는 요청 분리 뒤, 아무것도 기다리지 않음): '앱 대기'(waiting, 자동 부착 대기) 와 한눈에 구분한다 (E2E-12, B71)
STATE_KO = {"idle": "미부착", "connecting": "연결 중", "waiting": "앱 대기", "spawned": "기동 후 부착 중", "attached": "부착됨",
            "detached": "분리됨", "error": "오류"}
SCRIPT_STATE_KO = {"pending": "대기", "loading": "로드 중", "loaded": "로드됨", "unloaded": "해제", "error": "오류", "destroyed": "소멸",
                   "disabled": "비활성"}
DETACH_REASON_KO = {"application-requested": "요청에 의한 종료", "process-replaced": "프로세스 교체", "process-terminated": "프로세스 종료",
                    "connection-terminated": "frida-server 연결 종료", "device-lost": "기기 연결 끊김"}
COMMAND_ACTIONS = ("attach", "detach", "restart", "load", "unload", "reload", "probe", "import", "post")
TRANSITION_ACTIONS = ("attach", "detach", "restart")
REACHABLE_STATES = (HookState.ATTACHED, HookState.SPAWNED, HookState.WAITING)
WAIT_POLL_SECONDS = 3
PROBE_GRACE_DEFAULT = 20
STARTUP_TERMINATED_SECONDS = 5
TERMINATIONS_MAX = 50
PROCESS_RETRY_MAX = 3
STATUS_PUBLISH_SECONDS = 10
EVENT_BATCH_SECONDS = 0.25
EVENT_BATCH_MAX = 100
LOG_RATE_PER_SECOND = 20
INVALID_LOG_LIMIT = 3
UNLOAD_TIMEOUT = 5
HOOK_RELEASE_TIMEOUT = 3.0                 # 해제 전 훅 되돌림 응답을 기다리는 상한(초). 스크립트가 훅 안의 앱 스레드를 기다리는 상한(2초)보다 길어야 한다
HOOK_RELEASE_GRACE = 0.3                   # 되돌린 훅 안에 있던 앱 스레드가 빠져나올 시간(초)
RELEASE_TIMEOUT = 4.0                      # 일시 정지된 앱의 재개·종료 요청 각각의 상한(초)
STOP_APP_TIMEOUT = 5.0                     # stop() 이 진행 중인 앱 기동·재개를 기다리는 상한(초)
SPAWN_SETTLE_SECONDS = 30                  # 응답을 잃은 기동 요청이 기기에서 끝날 수 있는 기간(초). 기기 측 기동 제한(20초)보다 길어야 한다
LOST_SPAWN_POLL = 0.3                      # stop() 이 그 앱을 찾는 간격(초)
LOOKUP_TIMEOUT = 1.0                       # 재개하지 못한 앱의 기기를 다시 찾는 상한(초)
LEFTOVER_POLL_SECONDS = 5                  # 재접속하지 않는 상태에서 재개하지 못한 앱을 다시 확인하는 주기
STOP_UNLOAD_BUDGET = 2.5                   # stop() 이 스크립트 해제 전체에 쓰는 시간(초). 지나면 요청만 하고 넘어가 세션 분리까지 STOP_SESSION_LIMIT 안에 마친다
STOP_SESSION_LIMIT = 6.5                   # stop() 이 세션 분리까지 마칠 상한(초, 시작 기준). 엔진의 서비스 종료 상한(8초)보다 짧아야 한다
DEVICE_HINT_SECONDS = 3
RECONNECT_BACKOFF_CAP = 60
LOAD_BUDGET_LOG = "적용 지연 스크립트 {n}개 → 백그라운드 계속"
UNLOAD_REFUSED = "관측 스크립트는 마지막에 적용한 것만 해제할 수 있음 → 다시 적용은 xraygun hooks restart, 빼려면 hooks.disabled 에 적고 서버 재시작"
BUSY_DETAIL = "전환 진행 중 → 완료 후 재요청"
SPAWN_BUSY = "already in progress"          # 같은 앱의 이전 기동이 끝나지 않아 frida-server 가 거절한 요청 (InvalidOperationError)
STUCK_HINT = "앱이 멈춰 있으면 기기에서 강제 종료 후 재실행"
STOPPING_DETAIL = "후킹 서비스 종료 중 → 서버 재시작 후 재요청"
ALREADY_ATTACHED = "이미 부착된 세션 → 분리 후 재시도"
FRIDA_MISSING = "frida 패키지 미설치 → x-raygun 폴더에서 pip install -e '.[hooks]' (frida 17.x, 기기 frida-server 와 동일 버전)"
JAILED_TEXT = ("비탈옥/비루팅 상태(access=jailed) 또는 frida-server 미응답 → 기기에서 frida-server(root) 실행 확인, Gadget 없이는 계측 불가 "
               "(Gadget 재패키징은 범위 밖)")
DEVICE_LOST_TEXT = "기기 연결 끊김 (device-lost) → USB 연결·adb/usbmuxd 상태 확인 후 자동 재부착 대기"
CANCELLED_TEXT = "후킹 작업 취소 (요청)"
BRIDGES_MISSING = "브리지 번들 없음 → 패키지 재설치 또는 hooks.bridges_dir 지정"
SKIPPED_SYNTAX_PREFIX = "구문 검사 생략"
RUN_LAST_POLL_SECONDS = 1.0
ASLEEP_RETRY_SECONDS = 10.0
APP_ASLEEP_TEXT = "앱이 응답하지 않음 (화면 밖의 앱은 운영체제가 멈춤) → 기기 화면을 켜고 앱을 화면에 띄우면 이어서 적용"
JSONL_MAX_MIB = JSONL_MAX_BYTES // (1024 * 1024)
FILES_MAX_MIB = FILES_MAX_BYTES // (1024 * 1024)
DRIVER_CLOSE_TIMEOUT = 2.0
# 요청이 처리됐는지 알 수 없는 실패: 연결이 끊겨 응답을 받지 못했거나 서버에 닿지 못함
NO_ANSWER_ERRORS = ("TransportError", "InvalidOperationError", "ServerNotRunningError", "ProtocolError", "TimedOutError",
                    "OperationCancelledError")
WAIT_LOSS_ERRORS = ("TransportError", "ServerNotRunningError", "InvalidArgumentError", "ProtocolError", "InvalidOperationError")
# frida-server 미응답(ServerNotRunningError, access=jailed): 기기는 닿지만 서버가 아직 없다 → 시도 횟수를 소모하지 않는 느린 폴링으로 기다린다
# (§4.11 의 error 대신 detached; serve 뒤에 frida-server 를 띄워도 자동 재접속, RD-03)
SERVER_WAIT_POLL_SECONDS = 30
SERVER_WAIT_LOG_EVERY = 10                 # 폴링 실패 로그 주기 (첫 실패 뒤 10회마다 1줄)
SERVER_WAIT_TEXT = f"frida-server 실행 후 자동 재접속 ({SERVER_WAIT_POLL_SECONDS}초 주기, 즉시 재시도: xraygun hooks attach)"
PACKAGE_MISSING_TEXT = "패키지 미검출 ({package}) → 패키지명 오타 또는 미설치, adb shell pm list packages / frida-ps -Uai 로 확인"
PID_GONE_TEXT = "지정 pid {pid} 종료 → target.extra.process 를 이름으로 지정 또는 xraygun hooks attach"
# target.extra.process 로 지정한 프로세스명이 아직 없음 (보조 프로세스 선택 흐름): 패키지 경로와 같이 waiting 에서 3초 주기 재확인 (RT-01)
PROCESS_MISSING_TEXT = ("지정 프로세스 미실행 ({process}) → 기능 수행으로 프로세스 기동 후 자동 부착 (3초 주기 재확인), "
                        "주 프로세스 부착은 target.extra.process 제거")
# hooks.reconnect: false 면 frida-server 대기 폴링이 예약되지 않으므로 자동 재접속을 약속하지 않는다 (RT-02)
SERVER_WAIT_MANUAL_TEXT = "자동 재접속 비활성 (hooks.reconnect: false) → frida-server 실행 후 xraygun hooks attach 로 수동 재시도"
# hooks.wait_for_app: false → waiting 상태 없이 detached 에서 백오프 주기(최대 60초)로 앱 실행을 재확인한다 (RT-04)
APP_NOT_RUNNING_BACKOFF_TEXT = ("대상 앱 미실행 ({package}) → 앱 실행 후 자동 부착 대기 (hooks.wait_for_app: false, "
                                "백오프 주기 재확인, 최대 {cap}초)")
# hooks.reconnect_max: 0 (재부착 비활성) 인데 재부착이 필요해진 경우의 종료 안내 (RT-03: '재부착 0회 실패' 대신)
RECONNECT_DISABLED_TEXT = "재부착 비활성 (hooks.reconnect_max: 0) → 수동 재시작 필요 (xraygun hooks attach)"
# spawn 모드는 항상 패키지를 기동한다: target.extra.process 는 attach 모드의 프로세스 선택자일 뿐이다 (RT-05)
SPAWN_SELECTOR_TEXT = "target.extra.process ({process}) 는 attach 모드 선택자 → spawn 모드는 패키지 {package} 기동"
FILE_MASK_INLINE_BYTES = 64 * 1024         # 이보다 큰 텍스트 file 증적의 처리·저장은 워커 스레드에서 (루프 정지 방지, SEC-G3)
LOG_LIMIT_SECONDS = 10.0                   # 메시지마다 나올 수 있는 경고(처리 오류·용량 초과)의 키별 최소 간격, 생략분은 다음 줄에 합산 (SEC-G10)
KEEP_SESSIONS_RANGE = (1, 1000)
FILE_CARRY_BATCH = 20                      # 파일 증적 이월 단위: 종료 요청이 남은 파일 전부를 기다리지 않게 한다
RESTORE_TRIES = 3                          # 시작 시 차례로 시도하는 복원 후보 수 (관측이 없는 세션은 건너뛴다)
_BRIDGE_REF_RX = re.compile(r"ReferenceError: '(Java|ObjC|Swift)' is not defined")


class JailedDeviceError(Exception):
    """기기 파라미터 access=jailed: frida-server 미응답(Android droidy 백엔드) 또는 비탈옥 기기. 서버 대기(server-wait) 처리 대상."""


class HookCommandError(ValueError):
    """command() 거부: status_code (404/409/422) 와 detail 문구, lint 이슈 목록(422)."""

    def __init__(self, status_code: int, detail: str, issues: list[Any] | None = None) -> None:
        super().__init__(detail)
        self.status_code = int(status_code)
        self.detail = detail
        self.issues = list(issues or [])


class BuiltinExcludedError(KeyError):
    """resolve_scripts: 참조가 가리키는 내장 스크립트가 hooks.builtin 설정(none·목록)으로 카탈로그에서 빠짐. excluded = 이름 목록.

    KeyError 의 하위 클래스라 기존 호출자는 '스크립트 없음' 으로 처리하지만, 플러그인은 excluded 속성을 보고 skip 으로 구분한다.
    """

    def __init__(self, names: list[str]) -> None:
        self.excluded = list(names)
        super().__init__(f"내장 스크립트 hooks.builtin 설정으로 제외: {', '.join(self.excluded)} → hooks.builtin 에 추가 또는 auto")

    def __str__(self) -> str:
        return str(self.args[0]) if self.args else ""


class _SystemClock:
    def now(self) -> float:
        return time.time()

    def monotonic(self) -> float:
        return time.monotonic()


def _iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts if ts is not None else time.time()).astimezone().isoformat(timespec="seconds")


def connection_lost(exc: BaseException) -> bool:
    """대상·frida-server 와의 연결이 끊긴 실패인지. 부착하는 동안 앱이 종료되면 frida 는 TransportError 대신 ProtocolError(the connection is closed)
    를 내기도 한다 (실기기 확인): 버전 불일치(Unable to communicate with remote frida-server …)와 문구로 구분한다."""
    name = exception_name(exc)
    return name == "TransportError" or (name == "ProtocolError" and "connection is closed" in str(exc).lower())


def app_asleep(exc: BaseException) -> bool:
    """부착한 앱이 화면 밖에서 멈춘 실패인지. 연결은 살아 있고 요청만 25초 뒤 TransportError(timeout was reached)로 끝나며, 앱을 화면에 띄우면
    같은 세션에서 다시 된다 (실기기 확인). 끊긴 연결은 다른 문구(the connection is closed 등)를 낸다."""
    return exception_name(exc) in ("TransportError", "TimedOutError") and "timeout was reached" in str(exc).lower()


def diagnose(exc: BaseException, **ctx: Any) -> str:
    """예외 → 한국어 진단 문구 (§4.11). 클래스 이름으로 판별하므로 실제 frida 예외와 가짜 대역 모두 처리한다.

    ctx: device_id, host_version, package, attach_timeout, attempt, attempts_max, reason, names.
    """
    name = exception_name(exc)
    text = str(exc)
    host = ctx.get("host_version") or "?"
    if isinstance(exc, FridaUnavailable) or name == "FridaUnavailable":
        return FRIDA_MISSING
    if name == "InvalidArgumentError" and "device not found" in text:
        return f"기기 미검출 ({ctx.get('device_id') or '첫 USB 기기'}) → adb devices / idevice_id -l 로 연결 확인, hooks.device_timeout 조정"
    if name == "InvalidArgumentError" and "script(line" in text:
        return f"훅 스크립트 구문 오류 {ctx.get('file') or ''} → {text}"
    if name == "ServerNotRunningError":
        return "frida-server 연결 실패 → 기기에서 frida-server(root) 실행 상태·버전 확인 (기본 tcp:27042, 원격: hooks.remote 확인)"
    if name == "ProtocolError" and not connection_lost(exc):
        return f"frida-server 프로토콜 불일치 → 호스트 frida {host} 와 동일 버전의 frida-server 설치 필요"
    if (name == "NotSupportedError" and "jailed" in text.lower()) or name == "JailedDeviceError":
        return JAILED_TEXT
    if name == "ProcessNotFoundError" and "ambiguous" in text:
        names = ctx.get("names") or text.split(":", 1)[-1].strip()
        return f"프로세스명 중복 일치 ({names}) → target.extra.process 를 정확한 이름 또는 pid 로 지정"
    if name == "ProcessNotFoundError":
        if ctx.get("attempts_max"):            # 재부착 루프: 재탐지(1/3)가 아니라 재부착 시도 횟수로 센다 (RD-09)
            return f"앱 프로세스 소멸 → 재부착 시도 {ctx.get('attempt', 0)}/{ctx.get('attempts_max')}"
        return f"앱 프로세스 소멸 → 재탐지 ({ctx.get('attempt', 1)}/{PROCESS_RETRY_MAX})"
    if name in ("TimedOutError", "TimeoutError") or isinstance(exc, asyncio.TimeoutError):
        if ctx.get("phase") == "resume":
            return f"앱 재개 시간 초과 ({ctx.get('attach_timeout', '?')}초) → 기기·frida-server 상태 확인"
        if ctx.get("phase") == "spawn":
            return f"앱 기동 대기 시간 초과 ({ctx.get('attach_timeout', '?')}초, 기기 측 20초 제한) → 패키지명·기기 상태 확인"
        return f"부착 시간 초과 ({ctx.get('attach_timeout', '?')}초) → 기기 화면을 켜고 앱을 화면에 띄운 뒤 재시도, frida-server 상태 확인"
    if name == "ProcessNotRespondingError":
        return "앱 프로세스 무응답 → 기기 화면을 켜고 앱을 화면에 띄운 뒤 재시도, 계속되면 앱 재실행 (Android 는 화면 밖의 앱을 동결)"
    if name == "ExecutableNotFoundError":
        return f"앱 기동 실패 ({ctx.get('package') or '?'}) → 패키지 설치 여부 확인"
    if name == "PermissionDeniedError":
        return "계측 권한 거부 → frida-server root 실행·SELinux(--policy-softener) 확인"
    if connection_lost(exc):
        return (f"frida 연결 끊김 (reason={ctx.get('reason') or 'transport'}) → USB 연결·frida-server 상태 확인 후 자동 재접속 "
                f"{ctx.get('attempt', 0)}/{ctx.get('attempts_max', 0)}")
    if name == "InvalidOperationError":
        return "이전 앱 기동 요청 처리 중 → 기동 완료 후 부착" if SPAWN_BUSY in text else ""
    if name == "AddressInUseError":
        return "원격 frida-server 주소 사용 중 → hooks.remote 확인"
    if name == "OperationCancelledError" or isinstance(exc, asyncio.CancelledError):
        return "후킹 작업 취소 (요청)"
    if name == "AttributeError" and "SessionOptions" in text:
        return "지원하지 않는 세션 옵션 → hooks 설정 키 확인"
    if name == "NotSupportedError":
        return f"기기 백엔드 미지원 동작 → {text}"
    return f"후킹 서비스 오류: {name}: {text}"


def device_id(dev: Any) -> str:
    """기기 객체의 id. 다시 연결하면 객체는 바뀌어도 id 는 같다."""
    return str(getattr(dev, "id", "?"))


class LostSpawn(NamedTuple):
    """응답을 받지 못한 기동 요청 (새 앱의 pid 를 모름)."""
    at: float                                             # 요청이 끊긴 시각 (단조 시계)
    before: int | None                                    # 그때 부착돼 있던 앱의 pid: 앱 목록에 보여도 새로 기동한 앱이 아니다


def not_suspended(exc: BaseException) -> bool:
    """재개·종료 요청의 예외가 '정지된 앱이 없음' 을 뜻하는지: 프로세스 소멸(ProcessNotFoundError), frida-server 가 기동하지 않은
    pid(InvalidArgumentError: invalid PID, frida-server 가 다시 시작된 경우 포함). 이미 재개한 pid 의 재개 요청은 예외 없이 성공한다."""
    name = exception_name(exc)
    return name == "ProcessNotFoundError" or (name == "InvalidArgumentError" and "invalid pid" in str(exc).lower())


def _with_phase(exc: Exception, phase: str) -> Exception:
    """진단 문구가 실패한 단계(attach·resume)를 구분하도록 예외에 표시한다."""
    try:
        exc.xraygun_phase = phase                         # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        pass
    return exc


def failure_disposition(exc: BaseException) -> str:
    """예외 → 다음 상태: error(비일시적) | detached(백오프 재시도) | server-wait(frida-server 대기, 느린 폴링·시도 미소모) |
    retry(프로세스 재탐지) | ignore. §4.11 의 ServerNotRunningError/jailed → error 는 server-wait 로 바꿨다 (RD-03, 운영자가 serve 뒤에
    frida-server 를 띄우는 흐름)."""
    name = exception_name(exc)
    text = str(exc)
    if isinstance(exc, FridaUnavailable) or name == "FridaUnavailable":
        return "error"
    if name == "ServerNotRunningError" or name == "JailedDeviceError" or (name == "NotSupportedError" and "jailed" in text.lower()):
        return "server-wait"
    if name == "InvalidArgumentError" and "device not found" in text:
        return "detached"
    if name in ("TimedOutError", "TimeoutError", "ProcessNotRespondingError") or isinstance(exc, asyncio.TimeoutError):
        return "detached"                                  # 화면 밖에서 동결된 앱은 첫 부착에 시간 초과, 이후 부착에 무응답으로 답한다
    if connection_lost(exc):
        return "detached"
    if name == "ProcessNotFoundError" and "ambiguous" not in text:
        return "retry"
    if name == "InvalidOperationError":
        return "ignore"
    if name == "OperationCancelledError" or isinstance(exc, asyncio.CancelledError):
        return "ignore"
    return "error"


class ScriptGate:
    """스크립트 적용·해제의 순서. 적용끼리는 겹칠 수 있고(오래 걸리는 스크립트가 다른 요청을 막지 않는다) 해제는 단독으로 진행한다: 진행 중인 적용이
    끝나기를 기다리고, 그 뒤에 들어온 적용은 해제가 끝난 다음 진행한다."""

    def __init__(self) -> None:
        self._turn = asyncio.Lock()                       # 해제끼리의 순서
        self._idle, self._open = asyncio.Event(), asyncio.Event()
        self._idle.set()
        self._open.set()
        self._applying = self._unloading = 0

    @contextlib.asynccontextmanager
    async def applying(self) -> AsyncIterator[None]:
        while self._unloading:
            await self._open.wait()
        self._applying += 1
        self._idle.clear()
        try:
            yield
        finally:
            self._applying -= 1
            if not self._applying:
                self._idle.set()

    @contextlib.asynccontextmanager
    async def unloading(self) -> AsyncIterator[None]:
        self._unloading += 1
        self._open.clear()
        try:
            async with self._turn:
                while self._applying:
                    await self._idle.wait()
                yield
        finally:
            self._unloading -= 1
            if not self._unloading:
                self._open.set()


@dataclass
class ScriptRuntime:
    """카탈로그 항목의 런타임 상태 (scripts() 원소의 state/events/errors/... 부분)."""

    meta: ScriptMeta
    state: str = "pending"            # SCRIPT_STATE_KO 키
    handle: Any = None
    events: int = 0
    errors: int = 0
    loaded_at: str | None = None
    loaded_mono: float | None = None
    load_seq: int = 0                 # 로드 순서 (공유 훅 대상 규칙: 마지막으로 로드된 스크립트 판별, 같은 시각에 로드돼도 구분)
    hook_seq: int = 0                 # 훅이 실제로 걸린 순서 (되돌리기는 이 역순). spawn 은 앱 재개 뒤에 걸리므로 load_seq 와 다를 수 있다
    line_offset: int = 0
    stale: bool = False
    progress: dict[str, Any] | None = None
    bridges_loaded: list[str] = field(default_factory=list)
    bridge_mode: str | None = None    # 실제 적용한 브리지 레시피 (ReferenceError 후 lazy 재적용)
    bridge_retry_done: bool = False
    params: dict[str, Any] = field(default_factory=dict)   # 스펙 args (머리말 < hooks.params < args 순으로 병합)
    error: str | None = None
    issues: list[LintIssue] = field(default_factory=list)
    stage: str | None = None
    hello_seen: bool = False
    load_hung: bool = False           # 적용 시간이 지나도 응답이 없는 인스턴스가 기기에 남아 있음 → 해제 차례에 내린다
    asleep: bool = False              # 앱이 멈춰 적용하지 못함 → 대기로 두고 앱이 깨어나면 이어서 적용 (_retry_asleep)
    manual_unloaded: bool = False     # 운영자 hooks unload → 명시적 load/restart 전까지 자동 재적용(ensure_loaded·재부착) 안 함
    covered_mono: float | None = None   # 훅 적용 결과(progress hooked, partial 아님)를 받아 빠짐없이 관측하기 시작한 시각, 아니면 None
    observed_s: int = 0                 # 끊김 없이 관측한 가장 긴 구간(초). 재부착 구간은 더하지 않는다 (부재 판정 근거)

    def cover(self, now: float) -> None:
        """새 progress 반영: 훅이 모두 걸렸으면 관측 구간을 시작하고, 부분 관측·미적용이면 끝낸다."""
        p = self.progress or {}
        if p.get("phase") not in ("hooked", "idle") or p.get("hooked") == 0 or p.get("partial"):
            self.end_coverage(now)
        elif self.covered_mono is None:
            self.covered_mono = now

    def end_coverage(self, now: float) -> None:
        self.observed_s, self.covered_mono = max(self.observed_s, self.observing_seconds(now)), None

    def observing_seconds(self, now: float) -> int:
        return int(now - self.covered_mono) if self.covered_mono is not None and self.state == "loaded" else 0

    def to_dict(self) -> dict[str, Any]:
        d = self.meta.to_dict()
        d.update({
            "state": "disabled" if self.meta.disabled and self.state == "pending" else self.state,
            "events": self.events, "errors": self.errors, "loaded_at": self.loaded_at, "line_offset": self.line_offset,
            "stale": self.stale, "progress": dict(self.progress) if self.progress else None,
            "bridges_loaded": list(self.bridges_loaded), "lint": count_issues(self.issues) if self.issues else dict(self.meta.lint),
            "error": self.error,
            # 로드 순서: 대시보드가 해제 가능한 관측 스크립트(가장 나중에 로드된 스크립트일 때만, _check_unload_allowed)를 고를 때 쓴다 (E2E-04)
            "load_seq": self.load_seq,
        })
        return d


class HookService:
    """§4.12 공개 표면. DemoFrida 는 같은 클래스에 DemoFridaDriver 를 넣은 것이다."""

    def __init__(self, target: Any, config: Any, *, driver: FridaDriver | None = None, evidence_dir: str | None = None,
                 project_dir: Path | str | None = None, clock: Any = None, sleep: Callable[[float], Any] | None = None,
                 markers: Iterable[str] | None = None, description: str | None = None,
                 schedule: Callable[[float, Callable[[], None]], Any] | None = None, mask_mode: str = "off") -> None:
        self.target = target
        self._schedule_override = schedule
        self.config = config
        self.enabled = bool(getattr(config, "enabled", True))
        self.evidence_dir = str(evidence_dir) if evidence_dir else None
        self.project_dir = Path(project_dir) if project_dir else None
        self.scripts_dir = getattr(config, "scripts_dir", None)
        self.autobind = bool(getattr(config, "autobind", True))
        self.driver: FridaDriver | None = driver
        self._driver_error: str | None = None
        self.clock = clock or _SystemClock()
        self._sleep = sleep or asyncio.sleep
        self.markers = list(markers or [])
        self.mask_mode = str(mask_mode or "off")        # traffic.mask_mode: off(원문 유지) | partial | full (후킹에서 partial 은 full 과 같다)
        self.platform = str(getattr(target, "platform", "android"))
        self.package = str(getattr(target, "package", "") or "")
        self.mode = str(getattr(config, "mode", "attach") or "attach")
        self._effective_mode = self.mode
        self.state = HookState.IDLE
        self.detail = ""
        self.diagnostic: str | None = None
        self.bridge: Any = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self._explicit_description = description
        self.session_id: str | None = None
        self.restarted = False                    # 이 서버 실행에서 점검자가 hooks restart 로 새 회차를 시작했는지 (hook.* 의 대기 판단)
        self.buffers = BufferSet(int(getattr(config, "max_events", 5000)), self.package)
        self.writer: SessionWriter | None = None
        self.signals = SessionSignals()
        self.router = Router(trigger=self._trigger, log=self._router_log, is_locked=self._is_locked, item_status=self._item_status,
                             schedule=self._schedule_later)
        self.catalogue: dict[str, ScriptMeta] = {}
        self.runtimes: dict[str, ScriptRuntime] = {}
        self._scan_cache: dict[str, Any] = {}
        self._issues_by_path: dict[str, list[LintIssue]] = {}
        self._catalogue_built = False            # build_catalogue() 1회 이상 수행 여부 (scripts() 지연 구성용)
        self._lint_cache = LintCache(Path(self.evidence_dir) / "hooks" / "lint-cache.json" if self.evidence_dir else None)
        self._bridges = BridgeBundles(getattr(config, "bridges_dir", None))
        self._commands: asyncio.Queue | None = None
        self._stop_event: asyncio.Event | None = None
        self._stopping = False
        self._started = False
        self._tasks: set[asyncio.Task] = set()
        self._loops: set[asyncio.Task] = set()
        self._app_tasks: set[asyncio.Task] = set()          # 앱 기동·재개: 부른 작업이 취소되어도 끝까지 실행하고 stop() 이 기다린다
        self._stop_task: asyncio.Task | None = None
        self._suspended: tuple[Any, int] | None = None      # (기기, pid): spawn 으로 기동해 아직 재개하지 않은 앱
        # 남은 앱: 기동한 기기로 다시 연결되면 재개한다. 그사이 다른 기기가 연결될 수 있으므로 기기 id 와 함께 기억한다
        self._stuck_apps: set[tuple[str, int]] = set()      # (기기 id, pid): 재개를 요청했으나 확인하지 못한 앱
        self._lost_spawns: dict[str, LostSpawn] = {}      # 기기 id → 기동 요청의 응답을 받지 못한 앱: 패키지로 찾는다
        self._last_spawned: int | None = None
        self._spawning: list[str] = []                    # 기동 요청을 처리 중인 기기의 id
        self._resumed: set[tuple[str, int]] = set()       # 재개를 확인한 앱 (기기 id, pid)
        self._leftover_task: asyncio.Task | None = None
        self._transition: str | None = None
        self._wait_task: asyncio.Task | None = None
        self._reconnect_task: asyncio.Task | None = None
        self._load_task: asyncio.Task | None = None
        self._device: Any = None
        self.device_info: dict[str, Any] | None = None
        self.device_reachable = False
        self._session: Any = None
        self.pid: int | None = None
        self.process: str | None = None
        self._attached_mono: float | None = None
        self._attached_wall: float | None = None
        self._live_seconds_before = 0          # 같은 세션의 이전 부착 구간 누적(초)
        self.terminations: list[dict[str, Any]] = []   # 앱 프로세스 종료로 끝난 부착 구간 {seconds, probe(프로브 유예 안의 종료), crash(크래시 요약)}
        self.reconnects = 0
        self._attempt = 0
        self._reachable_last: bool | None = None
        self.app_installed: bool | None = None    # attach 모드 패키지 조회 결과: False = 기기 앱 목록에 없음(미설치·오타), None = 미확인
        self._pid_gone: int | None = None         # target.extra.process 로 지정한 pid 가 프로세스 목록에 없음
        self._process_missing: str | None = None  # target.extra.process 로 지정한 프로세스명이 프로세스 목록에 없음 (RT-01)
        self._log_limit: dict[str, tuple[float, int]] = {}   # 키 → (마지막 송출 monotonic, 그 뒤 생략 수)
        self.waiting_since: str | None = None
        self.restored_from: str | None = None
        self.restored_events = 0
        self._restore_done = False
        self.skew_ms: int | None = None
        self.frida_server: str | None = None
        self.runtime: str | None = None
        self.version_match: bool | None = None
        self._version_checked = False             # 이번 세션의 첫 hello 로 frida-server 버전을 비교했는지
        self.bypass_active: list[str] = []
        self.probe_active = False
        self._probe_loaded_mono: float | None = None
        self.detached_info: dict[str, Any] | None = None
        self._event_batch: list[dict[str, Any]] = []
        self._batch_dropped = 0
        self._log_rate: dict[str, list[float]] = {}
        self._log_skipped: dict[str, int] = {}
        self._invalid_logged: dict[str, int] = {}
        self._hook_release: dict[str, asyncio.Future[tuple[int, int]]] = {}   # 훅 되돌림 응답을 기다리는 스크립트
        self._script_gate = ScriptGate()                          # 스크립트 적용·해제 순서 (_bind_session 이 세션마다 새로 만든다)
        self._once: set[str] = set()
        self._first_evidence_mono: float | None = None
        self._attachments: list[dict[str, Any]] = []
        self._timeline: list[dict[str, Any]] = []
        self._status_seq = 0
        self._load_counter = itertools.count(1)
        self._last_status_publish = 0.0
        self.logs: list[tuple[str, str]] = []     # (level, msg) 사본 (bridge 없이 돌 때·테스트용)
        self._rate_gate = RateGate(HOOK_EVENT_RATE)
        self._carried: set[int] = set()           # 첫 부착 때 새 세션에 기록한 복원·병합 이벤트의 seq
        self._merged_sessions: set[str] = set()   # 버퍼에 병합된 세션 (자동 복원·hooks import·그 세션들이 이미 병합한 세션)
        self._used_session_ids: set[str] = set()  # 이 프로세스에서 만든 세션 id (같은 초 재시작의 id 재사용 방지)
        self._spec_args: dict[str, dict[str, Any]] = {}   # 스크립트 → 체크리스트 hook.* 스펙 args 병합 (항목 id 순, 충돌 시 앞 항목 우선)
        self._run_last_task: asyncio.Task | None = None
        self._asleep_task: asyncio.Task | None = None
        self._app_asleep = False                         # 앱이 멈춰 스크립트 적용을 기다리는 중 (상태의 diagnostic 으로 이유를 알린다)
        self._device_attach_task: asyncio.Task | None = None
        self._probe_token = 0
        self._probe_grace = float(PROBE_GRACE_DEFAULT)

    # ------------------------------------------------------------------ 설명·상태 읽기
    @property
    def description(self) -> str:
        if self._explicit_description:
            return self._explicit_description
        host = self._host_version()
        if self._driver_error:
            return f"frida 미설치 ({self._driver_error})"
        if self.device_info:
            return f"frida {host} → {self.device_info.get('id')} ({self.device_info.get('type')})"
        remote = getattr(self.config, "remote", None)
        where = remote or getattr(self.target, "device", None) or "첫 USB 기기"
        return f"frida {host} → {where}"

    def _host_version(self) -> str:
        if self.driver is None:
            return "?"
        try:
            return str(self.driver.version())
        except Exception:  # noqa: BLE001
            return "?"

    def reachable(self) -> bool:
        if self.state in REACHABLE_STATES:
            return True
        return self.state == HookState.DETACHED and self.buffers.has_events()

    def _attached_seconds_live(self) -> int:
        live = self._live_seconds_before
        if self._attached_mono is not None and self.state in (HookState.ATTACHED, HookState.SPAWNED):
            live += int(self.clock.monotonic() - self._attached_mono)
        return live

    def attached_seconds(self) -> int:
        return self._attached_seconds_live() + int(self.signals.restored_seconds or 0)

    def status(self) -> dict[str, Any]:
        counts = self.buffers.counts()
        counts["restored"] = self.restored_events
        scripts = self.scripts()
        loaded = sum(1 for s in scripts if s["state"] == "loaded")
        total = self.buffers.total_events()
        state_ko = STATE_KO[self.state.value]
        host = self._host_version()
        message = f"{state_ko} (스크립트 {loaded}개, 이벤트 {total}건)" if self.state != HookState.ERROR else f"{state_ko}: {self.diagnostic}"
        return {
            "enabled": self.enabled, "state": self.state.value, "state_ko": state_ko, "mode": self._effective_mode, "detail": self.detail,
            "reachable": self.reachable(), "device_reachable": self.device_reachable, "waiting_since": self.waiting_since,
            "app_installed": self.app_installed,
            "device": dict(self.device_info) if self.device_info else None,
            "frida": {"host": host, "server": self.frida_server, "runtime": self.runtime, "version_match": self.version_match,
                      "policy": getattr(self.config, "version_policy", "warn")},
            "pid": self.pid if self.state in (HookState.ATTACHED, HookState.SPAWNED) else None, "process": self.process,
            "session_id": self.session_id, "attached_at": _iso(self._attached_wall) if self._attached_wall else None,
            "uptime_s": self._attached_seconds_live(), "reconnects": self.reconnects, "skew_ms": self.skew_ms,
            "restored_from": self.restored_from, "restored_events": self.restored_events,
            "detached": copy.deepcopy(self.detached_info) if self.detached_info else None,
            "scripts": scripts, "bypass_active": list(self.bypass_active), "probe_active": self.probe_active,
            "counts": counts, "signals": self.signals.to_dict(), "terminations": [dict(t) for t in self.terminations],
            "diagnostic": self.diagnostic or (APP_ASLEEP_TEXT if self._app_asleep else None), "evidence_dir": f"hooks/{self.session_id}" if self.session_id else None, "message": message,
        }

    def scripts(self) -> list[dict[str, Any]]:
        """카탈로그 목록 (ScriptRuntime.to_dict + 끊김 없는 관측 시간). run() 전에 호출되면(엔진 start 의 자동 연결) 카탈로그를 먼저 구성한다."""
        if not self._catalogue_built:
            self.build_catalogue()
        out, now = [], self.clock.monotonic()
        for name in sorted(self.runtimes):
            rt = self.runtimes[name]
            live = rt.observing_seconds(now)
            out.append({**rt.to_dict(), "observing_s": live, "observed_s": max(rt.observed_s, live)})
        return out

    def events(self, scripts: list[str] | None = None, since_seq: int = 0, *, kinds: tuple[str, ...] | None = None,
               items: tuple[str, ...] | None = None, limit: int = 1000) -> list[HookEvent]:
        return self.buffers.events(scripts, since_seq, kinds=kinds, items=items, limit=limit)

    def event(self, ref: str) -> HookEvent | None:
        """'<session>:<seq>' (또는 '<seq>', ':<seq>') 조회 (수동 지정 증적 라벨).

        세션이 비었거나 현재 세션이면 현재 버퍼 → 현재 세션 jsonl. 다른 세션(복원 원본 포함)은 그 세션 디렉터리의 jsonl 만 본다:
        복원 재생은 seq 를 다시 매기므로 원 세션의 seq 를 현재 버퍼에서 찾으면 다른 이벤트가 나온다. 세션 id 형식(hk-…)이 아니거나
        evidence_dir/hooks/ 밖으로 해석되는 값은 None (경로 이탈 차단).
        """
        text = str(ref or "").strip()
        session, _, seq_text = text.rpartition(":")
        if not seq_text.isdigit():
            return None
        seq = int(seq_text)
        if session and not is_session_id(session):
            return None
        if not session or session == self.session_id:
            ev = self.buffers.get(seq)
            if ev is not None and (not session or ev.session in (None, session)):
                return ev
            if not session:
                return None
        directory = session_dir(self.evidence_dir, session)
        if directory is None or not directory.is_dir():
            return None
        if self.writer is not None and session == self.session_id:
            self.writer.flush(force=True)
        for path in sorted(directory.glob("*.jsonl")):
            ev = iter_jsonl_events(path, seq)              # 줄 단위 탐색 (64 MiB 파일도 통째로 읽지 않는다, D7)
            if ev is not None:
                ev.session = ev.session or session
                return ev
        return None

    def event_ref(self, ref: str) -> str:
        """세션을 생략한 참조(':<seq>'·'<seq>') → '<세션>:<seq>': 현재 세션, 첫 부착 전이면 복원한 이벤트의 원본 세션. 세션이 없는 참조를
        저장하면 다음 시작에서 다른 이벤트를 가리키고, 그 이벤트의 세션도 정리에서 보존되지 않는다. 바꿀 수 없으면 그대로 돌려준다."""
        text = str(ref or "").strip()
        session, _, seq = text.rpartition(":")
        if session or not seq.isdigit():
            return text
        return f"{self.session_id}:{int(seq)}" if self.session_id else self.buffers.origins.get(int(seq), text)

    def _evidence_file_exists(self, rel: str) -> bool:
        if not self.evidence_dir:
            return False
        try:
            return (Path(self.evidence_dir) / rel).is_file()
        except OSError:
            return False

    def _snapshot_files(self, names: list[str], events: list[HookEvent]) -> list[str]:
        """증적 파일 링크: 이벤트가 있는 스크립트의 <script>.jsonl (현재 세션, 부착 전이면 복원 원본 세션) + file 이벤트 경로.
        디스크에 실제로 있는 파일만 (없는 경로를 링크로 내보내지 않는다)."""
        files: list[str] = []
        for name in names:
            if not self.buffers.script_has_events(name):
                continue
            if self.session_id and self.writer is not None and self.writer.has_jsonl(name):
                files.append(f"hooks/{self.session_id}/{name}.jsonl")
            elif self.restored_from and self._evidence_file_exists(f"hooks/{self.restored_from}/{name}.jsonl"):
                files.append(f"hooks/{self.restored_from}/{name}.jsonl")
        for e in events:
            if e.kind == "file" and e.path and e.path not in files and self._evidence_file_exists(e.path):
                files.append(e.path)
        return files

    def snapshot(self, scripts: list[str]) -> BufferSnapshot:
        """플러그인용 사본. events_total 은 전체 스크립트의 앱 관측 수(evidence·finding·verdict; hello·progress·log 제외) → 부재 판정 근거."""
        names = list(scripts)
        events = self.buffers.events(names, limit=10**9)
        verdicts = self.buffers.verdicts_for(names)
        counts = self.buffers.counts(names)
        counts["restored"] = sum(1 for e in events if e.restored)
        files = self._snapshot_files(names, events)
        states = {}
        runtimes = self.runtimes
        for name in names:
            rt = runtimes.get(name)
            if rt is None:
                states[name] = "error"
            elif name in (getattr(self.config, "disabled", None) or []):
                states[name] = "disabled"
            elif rt.meta.disabled:
                states[name] = "disabled"
            elif not rt.meta.applies_to(self.platform):
                states[name] = "unsupported-platform"
            else:
                states[name] = rt.state
        return BufferSnapshot(events=events, verdicts=verdicts, counts=counts, signals=SessionSignals(**self.signals.to_dict()),
                              attached_seconds=self.attached_seconds(), events_total=self.buffers.app_events(),
                              bypass_active=list(self.bypass_active), probe_active=self.probe_active, session_id=self.session_id,
                              restored_from=self.restored_from, skew_ms=self.skew_ms, files=files, script_states=states,
                              dropped=self.buffers.dropped(names), evicted=self.buffers.evicted(names),
                              host_dropped=self.buffers.host_dropped(names))

    def probe_gate(self) -> bool:
        """부착됨 + autorun 관측 스크립트(run_last 제외) 전부 로드 시도 완료 → 프로브·run_last 스크립트 적용 가능."""
        if self.state != HookState.ATTACHED:
            return False
        disabled = set(getattr(self.config, "disabled", None) or [])
        for rt in list(self.runtimes.values()):
            meta = rt.meta
            if meta.mode == "observe" and meta.autorun and not meta.run_last and meta.applies_to(self.platform) and not meta.disabled \
                    and meta.name not in disabled and not rt.manual_unloaded and rt.state in ("pending", "loading"):
                return False
        return True

    # ------------------------------------------------------------------ 스크립트 해석·적용 (워커 스레드 호출 가능)
    def _excluded_builtin(self, bare: str, platform: str) -> str | None:
        """참조가 hooks.builtin 설정으로 카탈로그에서 빠진 내장 스크립트를 가리키면 그 이름 (플랫폼 접미사 보완 포함)."""
        known = builtin_names()
        candidates = [bare]
        if not bare.endswith(("_android", "_ios")):
            candidates.append(f"{bare}_{platform}")
        for name in candidates:
            if name in known and name not in self.catalogue:
                return name
        return None

    def resolve_scripts(self, refs: list[str], platform: str) -> list[str]:
        """참조 → 카탈로그 이름. 다른 플랫폼 참조는 조용히 제외. 알 수 없는 참조는 KeyError, hooks.builtin 으로 빠진 내장 스크립트만
        남으면 BuiltinExcludedError (KeyError 하위; 플러그인은 skip 으로 처리)."""
        out: list[str] = []
        excluded: list[str] = []
        other = "_ios" if platform == "android" else "_android"
        catalogue = list(self.catalogue.values())
        for raw in refs:
            ref = str(raw)
            bare = ref.split(":", 1)[1] if ref.startswith("builtin:") else ref
            if bare.endswith(other):
                continue
            try:
                meta = resolve_ref(ref, self.project_dir, catalogue=catalogue, platform=platform,
                                   script_timeout=int(getattr(self.config, "script_timeout", 30)))
            except KeyError:
                missing = self._excluded_builtin(bare, platform)
                if missing is None:
                    raise KeyError(f"후킹 스크립트 없음: {ref} → xraygun hooks list 로 확인") from None
                if missing not in excluded:
                    excluded.append(missing)
                continue
            if not meta.applies_to(platform):
                continue
            if meta.name not in out:
                out.append(meta.name)
        if not out and excluded:
            raise BuiltinExcludedError(excluded)
        return out

    def ensure_loaded(self, names: list[str], args: dict[str, Any] | None = None) -> dict[str, str]:
        """비차단: 현재 상태를 돌려주고 필요하면 루프에 로드를 예약한다 (pending|loading|loaded|error|unsupported-platform|disabled)."""
        out: dict[str, str] = {}
        disabled = set(getattr(self.config, "disabled", None) or [])
        runtimes = self.runtimes
        for name in names:
            rt = runtimes.get(name)
            if rt is None:
                out[name] = "error"
                continue
            if name in disabled or rt.meta.disabled:
                out[name] = "disabled"
                continue
            if not rt.meta.applies_to(self.platform):
                out[name] = "unsupported-platform"
                continue
            if rt.meta.mode in ("probe", "technique") and not rt.meta.autorun:
                if args:                                   # 프로브 targets·grace_seconds 등은 다음 적용(hooks probe·auto_load)에 쓰인다
                    rt.params = dict(args)
                out[name] = rt.state if rt.state in ("loaded", "loading", "error") else ("unloaded" if rt.manual_unloaded else "pending")
                continue
            if args and name not in self._spec_args:       # 체크리스트에서 미리 병합한 스펙 args 가 없을 때만 (L1)
                rt.params = dict(args)
            if rt.state in ("loaded", "loading", "error"):
                out[name] = rt.state
                continue
            if rt.manual_unloaded:                         # 운영자 해제 → 명시적 load/restart 전까지 다시 적용하지 않는다
                out[name] = "unloaded"
                continue
            out[name] = "pending"
            if self.state in (HookState.ATTACHED, HookState.SPAWNED) and self.loop is not None and not self._stopping:
                self._call_on_loop(self._request_load, name)
        return out

    def _request_load(self, name: str) -> None:
        rt = self.runtimes.get(name)
        if rt is None or rt.state in ("loaded", "loading", "error") or rt.asleep or rt.manual_unloaded or self._session is None:
            return
        if rt.meta.run_last and not self.probe_gate():     # run_last: 관측 스크립트 적용 완료(probe_gate) 뒤 run_last 로더가 적용
            self._start_run_last("late")
            return
        self._spawn(self._load_script(rt, "late"))

    def reset_item(self, item_id: str) -> None:
        self.router.reset_item(item_id)

    def on_scripts_changed(self, paths: list[str]) -> None:
        if self.loop is None:
            self._rescan(list(paths))
            return
        self._call_on_loop(lambda: self._spawn(self._rescan_async(list(paths))))

    async def _rescan_async(self, paths: list[str]) -> None:
        await asyncio.to_thread(self._rescan, paths)
        self._publish_status()

    def _rescan(self, changed: list[str] | None = None) -> None:
        """카탈로그 재구성(캐시) + lint; 로드된 스크립트의 내용이 바뀌면 stale 표시 (표시는 카탈로그 교체와 함께 루프 스레드에서)."""
        self.build_catalogue(mark_stale=True)
        self.lint()

    # ------------------------------------------------------------------ 카탈로그
    def _builtin_filter(self) -> Callable[[ScriptMeta], bool]:
        selection = getattr(self.config, "builtin", "auto")
        if selection == "none":
            return lambda meta: False
        if selection == "all":
            return lambda meta: True
        if isinstance(selection, list):
            chosen = set(selection)
            return lambda meta: meta.name in chosen
        # auto: 체크리스트 hook.* 스펙이 참조하는 이름 (bridge.hook_specs) + 우회 스크립트(수동 적용 목록에 표시). bridge 가 없으면 전부
        wanted = self._auto_builtin_names()
        if wanted is None:
            return lambda meta: True
        return lambda meta: meta.name in wanted or meta.mode == "technique"

    def _auto_builtin_names(self) -> set[str] | None:
        if self.bridge is None or not callable(getattr(self.bridge, "hook_specs", None)):
            return None
        try:
            specs = self.bridge.hook_specs()
        except Exception:  # noqa: BLE001
            return None
        from .scripts import auto_builtin_set, builtin_names
        items = []
        for item_id, spec_list in (specs or {}).items():
            items.append({"id": item_id, "platform": [self.platform], "checks": list(spec_list)})
        names = set(auto_builtin_set(items, self.platform, builtin_names_set=builtin_names()))
        return names

    def build_catalogue(self, *, mark_stale: bool = False) -> dict[str, ScriptMeta]:
        """내장(필터·플랫폼) + 프로젝트 스크립트(이름 중복 시 프로젝트가 내장을 대체) → runtimes 갱신 (상태 보존).

        파일 탐색은 호출 스레드(워커 가능)에서 하고, catalogue·runtimes 교체(사본을 만들어 통째로 바꿈)와 stale 표시는 루프 스레드에서
        한다 (루프가 돌고 있으면 넘기고 끝날 때까지 기다린다).
        """
        timeout = int(getattr(self.config, "script_timeout", 30))
        keep = self._builtin_filter()
        issues: dict[str, list[LintIssue]] = {}
        builtins = [m for m in builtin_catalog(script_timeout=timeout, cache=self._scan_cache, issues_out=issues)
                    if m.applies_to(self.platform) and keep(m)]
        project = scan_scripts(self.scripts_dir, origin="project", script_timeout=timeout, cache=self._scan_cache, issues_out=issues)
        catalogue: dict[str, ScriptMeta] = {m.name: m for m in builtins}
        overrides: list[ScriptMeta] = []
        for meta in project:
            if meta.name in catalogue and not meta.disabled:
                overrides.append(meta)
            catalogue[meta.name] = meta
        self._run_on_loop_sync(self._apply_catalogue, catalogue, issues, overrides, mark_stale)
        return catalogue

    def _apply_catalogue(self, catalogue: dict[str, ScriptMeta], issues: dict[str, list[LintIssue]], overrides: list[ScriptMeta],
                         mark_stale: bool) -> None:
        """(루프 스레드) 새 카탈로그 반영: runtimes 사본 구성 → 통째로 교체. 로드 중·로드됨 런타임은 카탈로그에서 빠져도 유지한다."""
        for meta in overrides:
            self._log_once(f"override:{meta.name}", f"내장 스크립트 대체: {meta.name} → {meta.path}")
        old = self.runtimes
        new: dict[str, ScriptRuntime] = {}
        for name, meta in catalogue.items():
            rt = old.get(name)
            if rt is None:
                new[name] = ScriptRuntime(meta=meta, issues=list(issues.get(meta.path, [])))
                continue
            if mark_stale and rt.state == "loaded" and rt.meta.sha256 != meta.sha256:
                rt.stale = True
                self._log(f"스크립트 변경 감지: {name} → xraygun hooks load {name} 또는 xraygun hooks restart 로 적용", "warn")
            rt.meta = meta
            rt.issues = list(issues.get(meta.path, [])) or rt.issues
            new[name] = rt
        for name, rt in old.items():
            if name not in new and rt.state in ("loaded", "loading"):
                new[name] = rt
        self._issues_by_path = issues
        self.catalogue = catalogue
        self.runtimes = new
        self._catalogue_built = True

    def _add_runtime(self, rt: ScriptRuntime) -> ScriptRuntime:
        """runtimes 에 1개 추가 (사본을 만들어 교체 → 다른 스레드의 순회와 충돌하지 않음)."""
        runtimes = dict(self.runtimes)
        runtimes[rt.meta.name] = rt
        self.runtimes = runtimes
        return rt

    def _compile_check_sync(self) -> Callable[[str, str], str | None] | None:
        """lint 용 동기 구문 검사 함수. 드라이버가 없거나 frida 미설치면 None."""
        drv = self.driver
        if drv is None:
            return None
        sync = getattr(drv, "compile_check_sync", None)
        if callable(sync):
            return sync
        check = getattr(drv, "compile_check", None)
        if not callable(check):
            return None

        def runner(source: str, name: str) -> str | None:
            result = check(source, name)
            if inspect.isawaitable(result):
                loop = self.loop
                try:
                    running = asyncio.get_running_loop()
                except RuntimeError:
                    running = None
                if loop is not None and loop.is_running() and running is not loop:
                    return asyncio.run_coroutine_threadsafe(result, loop).result(timeout=30)
                if running is None:
                    return asyncio.run(result)
                result.close()
                raise FridaUnavailable("비동기 compile_check 는 루프 스레드에서 직접 호출 불가")
            return result
        return runner

    def lint(self, paths: list[str] | None = None) -> list[LintResult]:
        """카탈로그(또는 지정 경로) lint → LintResult 목록. sha256 캐시(hooks/lint-cache.json) 를 쓴다."""
        compile_check = self._compile_check_sync()
        known_items = set(self.bridge.items) if self.bridge is not None and getattr(self.bridge, "items", None) else None
        host = self._host_version() if self.driver is not None else None
        results: list[LintResult] = []
        targets: list[tuple[ScriptMeta, list[LintIssue]]] = []
        if paths:
            for p in paths:
                path = Path(p)
                if not path.is_file():
                    continue
                meta, issues = load_script_file(path, origin="project", script_timeout=int(getattr(self.config, "script_timeout", 30)))
                targets.append((meta, list(issues)))
        else:
            for name in sorted(self.catalogue):
                meta = self.catalogue[name]
                targets.append((meta, list(self._issues_by_path.get(meta.path, []))))
        # 캐시 키: 소스 sha256 + 구문 검사 가능 여부 + 호스트 frida 버전 + 알려진 항목 집합 (어느 하나가 바뀌면 다시 검사)
        items_key = hashlib.sha256("\n".join(sorted(known_items)).encode("utf-8")).hexdigest()[:12] if known_items is not None else "-"
        context_key = f"{'compile' if compile_check is not None else 'regex'}:{host or '-'}:{items_key}:r{LINT_RULES_VERSION}"
        for meta, header_issues in targets:
            cache_key = f"{meta.sha256}:{context_key}" if meta.sha256 else None
            cached = self._lint_cache.get(cache_key) if cache_key else None
            if cached is not None:
                issues = cached
            else:
                issues = lint_script(meta.source, meta.name, compile_check=compile_check, origin=meta.origin, known_items=known_items,
                                     host_version=host if host != "?" else None, meta=meta)
                merged = list(header_issues)
                seen = {(i.level, i.line, i.message) for i in merged}
                for i in issues:
                    if (i.level, i.line, i.message) not in seen:
                        merged.append(i)
                issues = merged
                # 구문 검사를 하지 못한 결과는 저장하지 않는다 (frida 사용 가능해지면 다음 실행에서 구문 오류를 다시 잡는다)
                if cache_key and not any(i.message.startswith(SKIPPED_SYNTAX_PREFIX) for i in issues):
                    self._lint_cache.put(cache_key, issues)
            result = lint_result(meta, issues)
            rt = self.runtimes.get(meta.name)
            if rt is not None and rt.meta.path == meta.path:
                rt.issues = list(issues)
                rt.meta.lint = count_issues(issues)
            results.append(result)
        self._lint_cache.save()
        return results

    # ------------------------------------------------------------------ 로그·발행·스케줄 보조
    def _on_loop_thread(self) -> bool:
        loop = self.loop
        if loop is None:
            return True
        try:
            return asyncio.get_running_loop() is loop
        except RuntimeError:
            return False

    def _spawn(self, coro: Any, *, loop_task: bool = False) -> asyncio.Task | None:
        """작업 생성. loop_task=True 는 stop() 이 취소하는 장기 작업(명령 루프·주기 루프·대기·재부착·로드), 그 외는 로그·발행처럼
        짧은 1회성 작업으로 stop() 이 끝나기를 잠시 기다린다. 루프 밖 스레드에서 불리면 루프로 넘겨 만든다 (이때 반환값은 None)."""
        loop = self.loop
        if loop is None or loop.is_closed():
            if inspect.iscoroutine(coro):
                coro.close()
            return None
        if not self._on_loop_thread():
            try:
                loop.call_soon_threadsafe(self._spawn_now, coro, loop_task)
            except RuntimeError:                         # 루프 종료
                if inspect.iscoroutine(coro):
                    coro.close()
            return None
        return self._spawn_now(coro, loop_task)

    def _spawn_now(self, coro: Any, loop_task: bool) -> asyncio.Task | None:
        loop = self.loop
        if loop is None or loop.is_closed():
            if inspect.iscoroutine(coro):
                coro.close()
            return None
        task = loop.create_task(coro)
        target = self._loops if loop_task else self._tasks
        target.add(task)
        task.add_done_callback(target.discard)
        return task

    def _run_on_loop_sync(self, fn: Callable[..., Any], *args: Any) -> Any:
        """fn 을 루프 스레드에서 실행하고 결과를 돌려준다. 루프가 없거나 돌지 않거나 이미 루프 스레드면 바로 실행한다
        (워커 스레드가 루프를 기다리는 방향만 있으므로 교착이 없다)."""
        loop = self.loop
        if loop is None or loop.is_closed() or not loop.is_running() or self._on_loop_thread():
            return fn(*args)
        done: concurrent.futures.Future = concurrent.futures.Future()

        def runner() -> None:
            try:
                done.set_result(fn(*args))
            except BaseException as e:  # noqa: BLE001 - 호출 스레드로 그대로 전달
                done.set_exception(e)
        try:
            loop.call_soon_threadsafe(runner)
        except RuntimeError:
            return fn(*args)
        return done.result(timeout=30)

    def _call_on_loop(self, fn: Callable[..., Any], *args: Any) -> None:
        loop = self.loop
        if loop is None or loop.is_closed():
            fn(*args)
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            fn(*args)
            return
        try:
            loop.call_soon_threadsafe(fn, *args)
        except RuntimeError:
            fn(*args)

    def _schedule_later(self, delay: float, fn: Callable[[], None]) -> Any:
        if self._schedule_override is not None:
            return self._schedule_override(delay, fn)
        loop = self.loop
        if loop is None or loop.is_closed():
            fn()
            return None
        return loop.call_later(delay, fn)

    def _log(self, msg: str, level: str = "info") -> None:
        self.logs.append((level, msg))
        if len(self.logs) > 500:
            del self.logs[:-500]
        loop = self.loop
        if loop is not None and not loop.is_closed() and not self._on_loop_thread():
            try:                                         # 워커 스레드(카탈로그 준비·재검사·lint) → 엔진 로그는 루프 스레드에서
                loop.call_soon_threadsafe(self._emit_log, msg, level)
            except RuntimeError:
                pass
            return
        self._emit_log(msg, level)

    def _emit_log(self, msg: str, level: str) -> None:
        bridge = self.bridge
        if bridge is None or not callable(getattr(bridge, "log", None)):
            return
        try:
            res = bridge.log(msg, level, None, "hook")
        except TypeError:
            res = bridge.log(msg, level)
        if inspect.isawaitable(res):
            self._spawn(res)

    def _log_once(self, key: str, msg: str, level: str = "info") -> None:
        if key in self._once:
            return
        self._once.add(key)
        self._log(msg, level)

    def _log_limited(self, key: str, msg: str, level: str = "warn", every: float = LOG_LIMIT_SECONDS) -> None:
        """메시지마다 나올 수 있는 경고를 키별로 every 초에 1줄로 묶는다 (생략분은 다음 줄에 `외 N건 생략`). 대시보드 로그 창·WS 구독자를
        메시지 수만큼의 경고로 밀어내지 않는다 (SEC-G10)."""
        now = self.clock.monotonic()
        last, skipped = self._log_limit.get(key, (None, 0))
        if last is not None and now - last < every:
            self._log_limit[key] = (last, skipped + 1)
            return
        self._log_limit[key] = (now, 0)
        self._log(msg + (f" (외 {skipped}건 생략)" if skipped else ""), level)

    def _router_log(self, msg: str, level: str = "warn") -> None:
        self._log(msg, level)

    def _trigger(self, item_id: str, names: set[str], by: str) -> None:
        bridge = self.bridge
        if bridge is None or not callable(getattr(bridge, "trigger_checks", None)):
            return
        try:
            bridge.trigger_checks(item_id, set(names), by)
        except Exception as e:  # noqa: BLE001
            self._log(f"항목 재점검 요청 실패 ({item_id}): {type(e).__name__}: {e}", "warn")

    def _is_locked(self, item_id: str) -> bool:
        fn = getattr(self.bridge, "is_locked", None) if self.bridge is not None else None
        try:
            return bool(fn(item_id)) if callable(fn) else False
        except Exception:  # noqa: BLE001
            return False

    def _item_status(self, item_id: str) -> str:
        fn = getattr(self.bridge, "item_status", None) if self.bridge is not None else None
        try:
            return str(fn(item_id)) if callable(fn) else ""
        except Exception:  # noqa: BLE001
            return ""

    def _publish(self, event: dict[str, Any]) -> None:
        bridge = self.bridge
        if bridge is None or not callable(getattr(bridge, "publish", None)):
            return
        loop = self.loop
        if loop is not None and not loop.is_closed() and not self._on_loop_thread():
            try:
                loop.call_soon_threadsafe(self._publish, event)
            except RuntimeError:
                pass
            return
        try:
            res = bridge.publish(event)
        except Exception:  # noqa: BLE001
            return
        if inspect.isawaitable(res):
            self._spawn(res)

    def _publish_status(self) -> None:
        self._status_seq += 1
        self._last_status_publish = self.clock.monotonic()
        self._publish({"type": "hook", "ts": _iso(self.clock.now()), "hook": self.status()})

    def _notify_reachable(self) -> None:
        value = self.reachable()
        if value == self._reachable_last:
            return
        self._reachable_last = value
        bridge = self.bridge
        fn = getattr(bridge, "hooks_reachable_changed", None) if bridge is not None else None
        if callable(fn):
            try:
                fn(value)
            except Exception as e:  # noqa: BLE001
                self._log(f"도달성 변경 통지 실패: {type(e).__name__}: {e}", "warn")

    def _set_state(self, state: HookState, detail: str | None = None, *, diagnostic: str | None = None, log: str | None = None,
                   level: str = "info") -> None:
        self.state = state
        if detail is not None:
            self.detail = detail
        if state != HookState.ERROR:
            self.diagnostic = diagnostic
        else:
            self.diagnostic = diagnostic or self.diagnostic
        if state != HookState.WAITING:
            self.waiting_since = None
        if log:
            self._log(log, level)
        self._timeline.append({"ts": _iso(self.clock.now()), "state": state.value, "detail": self.detail, "pid": self.pid})
        if len(self._timeline) > 200:
            del self._timeline[:-200]
        self._write_session_json()
        self._publish_status()
        self._notify_reachable()

    # ------------------------------------------------------------------ 생명주기
    async def run(self, bridge: Any) -> None:
        """엔진이 띄우는 본 작업: 준비(드라이버·카탈로그·lint·정리·복원 후보) → autostart 부착 → stop() 까지 대기.

        종료 요청은 되돌리지 않는다: run() 보다 먼저 불린 stop()(엔진의 시작 직후 종료, 직접 호출)은 드라이버·카탈로그 준비와 부착 없이 곧바로
        반환하게 하고(이전: 종료 상태를 초기화해 요청을 잃고 다음 stop() 까지 부착·대기), 준비 중에 불린 stop() 은 각 준비 단계 뒤에 확인해
        명령·주기 루프와 autostart 부착을 만들지 않고 반환한다 (종료 뒤 기기 부착 방지)."""
        self.bridge = bridge
        self.loop = asyncio.get_running_loop()
        if self._stopping:
            self._stop_event = self._stop_event or asyncio.Event()
            self._stop_event.set()
            return
        self._stop_event = asyncio.Event()
        self._commands = asyncio.Queue()
        self._started = True
        try:
            await self._run_started()
        finally:
            self._started = False

    async def _run_started(self) -> None:
        """run() 본문: 준비 단계마다 종료 요청을 확인하고(있으면 반환), 루프·부착을 띄운 뒤 stop() 까지 대기."""
        if self.driver is None:
            try:
                from .driver import RealFridaDriver
                self.driver = RealFridaDriver(self.loop)
            except FridaUnavailable as e:
                self._driver_error = e.reason
        self._router_bind_from_bridge()
        try:
            await asyncio.to_thread(self._prepare_catalogue)
        except Exception as e:  # noqa: BLE001
            self._log(f"후킹 스크립트 카탈로그 준비 오류: {type(e).__name__}: {e}", "warn")
        if self._stopping:
            return
        self._router_bind_headers()
        for warning in self._bridges.warnings:            # 브리지 번들 해시 불일치·번들 없음 (§4.6 3단계)
            self._log_once(f"bridges:{warning}", warning, "warn")
        if self.evidence_dir:
            keep = self._keep_sessions()
            try:
                protected = await asyncio.to_thread(self._protected_sessions, keep)
                if self._stopping:
                    return
                removed = await asyncio.to_thread(prune_sessions, self.evidence_dir, keep, exclude=protected)
            except Exception as e:  # noqa: BLE001 - 보존할 세션을 정하지 못하면 아무것도 지우지 않는다
                self._log(f"후킹 세션 정리 오류: {type(e).__name__}: {e} → 이번 시작은 정리 생략", "warn")
            else:
                if removed:
                    kept = f", 증적·복원 참조 세션 {len(protected)}개 보존" if protected else ""
                    self._log(f"오래된 후킹 세션 정리: {len(removed)}개 (최신 {keep}개 유지{kept})")
            if self._stopping:
                return
        self.detail = "이전 세션 관측 복원 중"
        self._publish_status()
        try:
            await self._restore_at_start()
        except Exception as e:  # noqa: BLE001
            self._log(f"후킹 관측 복원 오류: {type(e).__name__}: {e} → 빈 버퍼로 시작", "warn")
        finally:
            if self.detail == "이전 세션 관측 복원 중":
                self.detail = ""
        if self._stopping:
            return
        self._spawn(self._command_loop(), loop_task=True)
        self._spawn(self._periodic_loop(), loop_task=True)
        if self._driver_error:
            self._set_state(HookState.ERROR, "frida 미설치", diagnostic=FRIDA_MISSING, log=f"후킹 서비스 오류: {FRIDA_MISSING}", level="error")
        elif getattr(self.config, "autostart", True):
            self._spawn(self._auto_attach(self.mode))
        else:
            self._publish_status()
        assert self._stop_event is not None
        await self._stop_event.wait()

    def _prepare_catalogue(self) -> None:
        self.build_catalogue()
        self.lint()

    def _keep_sessions(self) -> int:
        """보존할 세션 디렉터리 수: hooks.keep_sessions (설정 키가 없으면 HOOK_SESSIONS_KEEP), 1 이상 1000 이하."""
        try:
            keep = int(getattr(self.config, "keep_sessions", HOOK_SESSIONS_KEEP) or HOOK_SESSIONS_KEEP)
        except (TypeError, ValueError):
            keep = HOOK_SESSIONS_KEEP
        return max(KEEP_SESSIONS_RANGE[0], min(KEEP_SESSIONS_RANGE[1], keep))

    def _linked_sessions(self, sessions: list[dict[str, Any]]) -> set[str]:
        """상태 파일이 참조하는 세션 (D3): 점검자가 지정한 증적과 현재 점검 결과(판정을 고정한 항목은 다시 평가되지 않아 이전 세션을 계속
        가리킨다). 상태 파일을 읽지 못하면 예외. 엔진이 해석하지 못해 따로 보존한 상태 파일(.bak)이 있으면, 그때까지 시작한 세션은 무엇이
        참조되었는지 알 수 없으므로 모두 남긴다."""
        path = getattr(self.bridge, "state_path", None)
        if not path:
            return set()
        linked = referenced_sessions(path)
        try:
            damaged = os.stat(f"{path}.bak").st_mtime
        except FileNotFoundError:
            return linked
        return linked | {str(info.get("_id")) for info in sessions if (session_started(info) or 0.0) <= damaged}

    def _restorable_sessions(self, sessions: list[dict[str, Any]]) -> set[str]:
        """앱·기기별 복원 후보 (restore_hours 이내 최신 RESTORE_TRIES 개): 다른 대상을 여러 번 점검한 뒤 돌아와도 관측을 복원할 수 있다."""
        hours = int(getattr(self.config, "restore_hours", 24))
        now = self.clock.now()
        groups: dict[tuple[str, str], list[str]] = {}
        for info in sessions if hours > 0 else []:
            age = session_age_hours(info, now)
            if not info.get("package") or age is None or age > hours:
                continue
            device = info.get("device") if isinstance(info.get("device"), dict) else {}
            groups.setdefault((str(info["package"]), str(device.get("id") or "")), []).append(str(info.get("_id")))
        return {sid for group in groups.values() for sid in group[:RESTORE_TRIES]}

    def _protected_sessions(self, keep: int) -> set[str]:
        """최신 keep 개 밖에서 보존할 세션 (D3): 상태 파일이 참조하는 세션, 복원 후보, 최신 세션의 직전 복원 원본(restored_from), 그리고 남는
        세션의 file 이벤트가 아직 가리키는 원본 세션(이월 전 형식·이월 실패).

        병합 이력 전체(merged_sessions)는 보호하지 않는다: 버퍼에 남아 있던 관측과 파일 증적은 새 세션으로 이월되어 있고, 이력은 재시작마다
        길어지므로 이력을 보호하면 restore_hours 안의 재시작이 이어지는 동안 아무 세션도 정리되지 않는다."""
        sessions = list_sessions(self.evidence_dir)
        newest, expired = sessions[:keep], {str(info.get("_id")): str(info["_dir"]) for info in sessions[keep:]}
        if not expired:
            return set()
        protected = self._linked_sessions(sessions) | self._restorable_sessions(sessions) | {str(info.get("restored_from") or "") for info in newest}
        if any(sid not in protected and has_file_evidence(directory) for sid, directory in expired.items()):
            scan = [str(info["_dir"]) for info in newest] + [directory for sid, directory in expired.items() if sid in protected]
            for directory in scan:                          # 새로 보존하는 원본도 이어서 확인한다 (순회 중 추가)
                origins = (file_evidence_sessions(directory) & expired.keys()) - protected
                protected |= origins
                scan.extend(expired[sid] for sid in origins)
        return protected & expired.keys()

    def _router_bind_from_bridge(self) -> None:
        bridge = self.bridge
        fn = getattr(bridge, "hook_specs", None) if bridge is not None else None
        if not callable(fn):
            return
        try:
            specs = fn()
        except Exception:  # noqa: BLE001
            return
        spec_args: dict[str, dict[str, Any]] = {}
        arg_origin: dict[tuple[str, str], str] = {}
        for item_id in sorted(specs or {}):
            for spec in (specs or {})[item_id]:
                params = getattr(spec, "params", None) or (spec.get("params") if isinstance(spec, dict) else {}) or {}
                spec_name = getattr(spec, "name", None) or (spec.get("name") if isinstance(spec, dict) else "")
                refs: list[str] = []
                scripts = params.get("scripts")
                if isinstance(scripts, list):
                    refs.extend(str(s) for s in scripts)
                elif isinstance(scripts, str):
                    refs.append(scripts)
                if isinstance(params.get("script"), str):
                    refs.append(params["script"])
                if spec_name == "hook.probe" and not refs:
                    refs.append(f"hook_detection_probe_{self.platform}")
                args = params.get("args") if spec_name == "hook.observe" and isinstance(params.get("args"), dict) else None
                for ref in refs:
                    bare = ref.split(":", 1)[1] if ref.startswith("builtin:") else ref
                    names = [bare]
                    self.router.bind(bare, item_id, str(spec_name))
                    done = complete_platform_suffix(bare, self.platform, [bare + "_android", bare + "_ios"])
                    if done and done != bare:
                        self.router.bind(done, item_id, str(spec_name))
                        names.append(done)
                    for name in names if args else []:
                        self._merge_spec_args(spec_args, arg_origin, name, item_id, args)
        self._spec_args = spec_args

    def _merge_spec_args(self, spec_args: dict[str, dict[str, Any]], origin: dict[tuple[str, str], str], script: str, item_id: str,
                         args: dict[str, Any]) -> None:
        """스펙 args 결정적 병합 (항목 id 오름차순, 같은 키의 다른 값은 앞 항목 우선 + 1회 경고). 부착 시 로드 전에 적용된다 (§4.7 순서:
        머리말 params < hooks.params[name] < 스펙 args)."""
        target = spec_args.setdefault(script, {})
        for key, value in args.items():
            if key in target:
                if target[key] != value:
                    first = origin.get((script, key), "?")
                    self._log_once(f"spec-args:{script}:{key}",
                                   f"스펙 args 값 충돌: {script}.{key} ({first} 값 우선, {item_id} 값 미적용) → 체크리스트 스펙 args 정리", "warn")
                continue
            target[key] = value
            origin[(script, key)] = item_id

    def _router_bind_headers(self) -> None:
        """프로젝트 스크립트 머리말 items → hook.observe 라우팅 (hooks.autobind 일 때만; 꺼져 있으면 Router 가 미연결 항목으로 기록)."""
        if not self.autobind:
            return
        for meta in list(self.catalogue.values()):
            if meta.origin != "project":
                continue
            for item in meta.items:
                existing = {spec for (i, spec) in self.router.bindings.get(meta.name, set()) if i == item}
                if not existing:
                    self.router.bind(meta.name, item, "hook.observe")

    async def stop(self) -> None:
        """멱등 종료: 대기·재부착·로드 작업 취소, 일시 정지된 앱 재개, 스크립트 해제, 세션 분리(application-requested), 증적 flush. 서버의 종료
        신호와 엔진의 stop() 이 겹쳐 불러도 정리는 한 번만 하고 모두 그 완료를 기다린다. 정리 작업이 밖에서 취소되면(Ctrl-C 재입력으로 서버가 모든
        작업을 취소) 기다리던 엔진의 나머지 정리(트래픽 세션 종료, 상태 저장)까지 끊지 않고 남은 정리를 이어서 한다."""
        self._stopping = True
        while self._stop_task is None or not self._stop_task.done() or self._stop_task.cancelled():
            if self._stop_task is None or self._stop_task.cancelled():
                self._stop_task = asyncio.get_running_loop().create_task(self._stop())
            await asyncio.wait({self._stop_task})         # 기다리는 쪽이 취소되어도 정리 작업은 계속된다
        self._stop_task.result()

    async def _stop(self) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + STOP_SESSION_LIMIT
        for task in (self._wait_task, self._reconnect_task, self._load_task, self._run_last_task, self._asleep_task, self._device_attach_task,
                     self._leftover_task):
            if task is not None and not task.done():
                task.cancel()
        try:
            await self._settle_app()                  # 스크립트 해제가 오래 걸려도 앱은 재개되도록 먼저 처리
            if self.writer is not None:               # 응답 없는 기기의 세션 분리를 기다리다 중단되어도 관측은 남긴다
                self.writer.close()
            try:
                await asyncio.wait_for(self._teardown_session(reason_log="후킹 세션 종료 (요청)"), max(1.0, deadline - loop.time()))
            except asyncio.TimeoutError:
                self._log("후킹 세션 종료 응답 없음 → 분리 확인 없이 종료", "warn")
            except Exception as e:  # noqa: BLE001
                self._log(f"후킹 세션 종료 중 오류: {type(e).__name__}: {e} → 강제 진행", "warn")
        finally:
            self._set_state(HookState.IDLE, "종료")
            if self.writer is not None:
                self.writer.close()
            self._lint_cache.save()
            if self._stop_event is not None:
                self._stop_event.set()
            for task in list(self._loops):
                if not task.done():
                    task.cancel()
            while self._commands is not None and not self._commands.empty():     # 차례가 오지 않은 명령의 요청자를 기다리게 두지 않는다
                fut = self._commands.get_nowait()[2]
                if not fut.done():
                    fut.set_exception(HookCommandError(409, STOPPING_DETAIL))
        pending = [t for t in self._tasks if not t.done()]
        if pending:                                   # 로그·발행 1회성 작업은 잠시 기다려 마지막 로그가 엔진에 닿게 한다
            try:
                await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), 1.0)
            except asyncio.TimeoutError:
                for task in pending:
                    task.cancel()
        await self._close_driver()

    async def _close_driver(self) -> None:
        """드라이버 정리 (RealFridaDriver: lint 용 시스템 세션 frida.attach(0) 분리). 동기 frida 호출이라 워커 스레드에서, 시간 제한."""
        close = getattr(self.driver, "close", None)
        if not callable(close):
            return
        try:
            await asyncio.wait_for(asyncio.to_thread(close), DRIVER_CLOSE_TIMEOUT)
        except Exception:  # noqa: BLE001 - 종료 경로는 정리 실패로 멈추지 않는다
            pass

    async def on_device(self, connected: bool) -> None:
        """엔진 기기 모니터 통지. 연결: 시도 횟수 초기화 + (오류·분리 상태면) 3초 뒤 부착을 작업으로 예약하고 바로 반환한다 (엔진의 기기
        폴링을 부착·스크립트 로드 동안 막지 않는다). 미연결: 3초 뒤 서비스 자체 기기 도달성 확인."""
        if connected:
            self._attempt = 0
            if self.state in (HookState.ERROR, HookState.DETACHED) and getattr(self.config, "autostart", True) and not self._driver_error \
                    and not self._stopping:
                if self._device_attach_task is None or self._device_attach_task.done():
                    self._log("기기 재연결 → 후킹 서비스 재시작")
                    self._device_attach_task = self._spawn(self._attach_after_hint(), loop_task=True)
            return
        if self.state in (HookState.ATTACHED, HookState.SPAWNED, HookState.WAITING, HookState.CONNECTING):
            self._spawn(self._device_hint_probe(), loop_task=True)

    async def _attach_after_hint(self) -> None:
        await self._sleep(DEVICE_HINT_SECONDS)            # frida-server 재기동 대기
        if self._stopping or self.state not in (HookState.ERROR, HookState.DETACHED) or self._commands is None:
            return
        try:
            await self._enqueue("attach", {"mode": self._effective_mode})
        except HookCommandError as e:
            self._log(f"기기 재연결 후 부착 요청 거부: {e.detail}", "warn")

    async def _device_hint_probe(self) -> None:
        """엔진 기기 모니터의 미연결 통지: 3초 뒤 서비스 자체 기기 도달성을 확인하고, 실패일 때만 device-lost 로 처리한다."""
        await self._sleep(DEVICE_HINT_SECONDS)
        if self._stopping or self._device is None or self.driver is None:
            return
        try:
            await asyncio.wait_for(self.driver.query_system_parameters(self._device), int(getattr(self.config, "device_timeout", 10)))
        except Exception:  # noqa: BLE001
            self._on_device_lost()
            return
        self._log_once("device-hint", "기기 모니터 미연결 통지 → 후킹 서비스 기기 도달 확인, 계속 관측")

    # ------------------------------------------------------------------ 명령 직렬화
    async def command(self, action: str, *, script: str | None = None, mode: str | None = None, params: dict | None = None,
                      session: str | None = None) -> dict[str, Any]:
        if action not in COMMAND_ACTIONS:
            raise HookCommandError(400, f"알 수 없는 action: {action}")
        if self._stopping:
            raise HookCommandError(409, STOPPING_DETAIL)
        if action in TRANSITION_ACTIONS and self._transition is not None:
            raise HookCommandError(409, BUSY_DETAIL)
        if not self._started or self._commands is None or self.loop is None:
            raise HookCommandError(409, "후킹 서비스 미시작 → 엔진 시작 후 재요청")
        return await self._enqueue(action, {"script": script, "mode": mode, "params": params, "session": session})

    async def _auto_attach(self, mode: str) -> None:
        """도구가 스스로 시작한 부착: 결과를 받을 요청자가 없으므로 거부·취소(종료 중 포함)는 넘긴다 (실패 사유는 상태와 로그에 남는다)."""
        try:
            await self._enqueue("attach", {"mode": mode})
        except HookCommandError:
            pass

    async def _enqueue(self, action: str, kwargs: dict[str, Any]) -> dict[str, Any]:
        assert self._commands is not None and self.loop is not None
        fut: asyncio.Future = self.loop.create_future()
        await self._commands.put((action, kwargs, fut))
        return await fut

    async def _command_loop(self) -> None:
        assert self._commands is not None
        while not self._stopping:
            action, kwargs, fut = await self._commands.get()
            if fut.done():
                continue
            result, error = None, None
            try:
                result = await self._execute(action, kwargs)
                if self._stopping and action in ("attach", "restart"):    # 기동·부착을 마치기 전에 종료됨
                    error = HookCommandError(409, STOPPING_DETAIL)
            except HookCommandError as e:
                error = e
            except asyncio.CancelledError:
                if not fut.done():
                    fut.set_exception(HookCommandError(409, "후킹 작업 취소 (요청)"))
                raise
            except Exception as e:  # noqa: BLE001
                self._log(f"후킹 명령 오류 ({action}): {type(e).__name__}: {e}", "error")
                error = HookCommandError(500, f"후킹 명령 오류 ({action}): {type(e).__name__}: {e}")
            if fut.done():                                # 요청자가 기다리기를 그만둠(취소): 명령 루프는 계속 돈다
                continue
            if error is not None:
                fut.set_exception(error)
            else:
                fut.set_result(result)

    async def _execute(self, action: str, kw: dict[str, Any]) -> dict[str, Any]:
        if action == "attach":
            if self.state in (HookState.ATTACHED, HookState.SPAWNED):
                raise HookCommandError(409, ALREADY_ATTACHED)
            if self._transition is not None:
                raise HookCommandError(409, BUSY_DETAIL)
            await self._attach(kw.get("mode") or self._effective_mode, new_session=False)
            return self.status()
        if action == "detach":
            if self._transition is not None:
                raise HookCommandError(409, BUSY_DETAIL)
            await self._detach_requested()
            return self.status()
        if action == "restart":
            if self._transition is not None:
                raise HookCommandError(409, BUSY_DETAIL)
            await self._restart(kw.get("mode") or self._effective_mode)
            return self.status()
        if action in ("load", "reload"):
            return await self._load_command(kw.get("script") or "", kw.get("params"))
        if action == "unload":
            return await self._unload_command(kw.get("script") or "")
        if action == "probe":
            return await self._probe_command(kw.get("params"))
        if action == "import":
            return await self._import_command(kw.get("session") or "")
        if action == "post":
            return self._post_command(kw.get("script") or "", kw.get("params") or {})
        raise HookCommandError(400, f"알 수 없는 action: {action}")

    # ------------------------------------------------------------------ 기기·프로세스 선택
    def _device_label(self) -> str:
        return str(getattr(self.config, "remote", None) or getattr(self.target, "device", None) or "첫 USB 기기")

    async def _find_device(self, timeout: float, margin: float = 5.0, *, known: str | None = None) -> Any:
        """설정한 기기의 기기 객체를 찾는다 (연결이 끊긴 기기 객체는 되살아나지 않으므로 다시 연결할 때마다 새로 찾는다). known 을 주면 설정 대신
        그 id 의 기기를 찾는다."""
        assert self.driver is not None
        remote = getattr(self.config, "remote", None)
        wanted = known or getattr(self.target, "device", None)
        if remote:
            return await asyncio.wait_for(self.driver.add_remote_device(remote, getattr(self.config, "remote_token", None)), timeout + margin)
        if wanted:
            return await asyncio.wait_for(self.driver.get_device(str(wanted), timeout), timeout + margin)
        devices = await asyncio.wait_for(self.driver.enumerate_devices(), timeout + margin)
        usb = [d for d in devices if str(getattr(d, "type", "")) == "usb"]
        if len(usb) > 1:
            raise HookCommandError(409, "USB 기기 2대 이상 → target.device 에 adb 시리얼 또는 UDID 지정")
        return await asyncio.wait_for(self.driver.get_usb_device(timeout), timeout + margin)

    async def _select_device(self) -> Any:
        assert self.driver is not None
        cfg = self.config
        timeout = float(getattr(cfg, "device_timeout", 10))
        dev = await self._find_device(timeout)
        params = await asyncio.wait_for(self.driver.query_system_parameters(dev), timeout + 5)
        os_info = params.get("os") if isinstance(params.get("os"), dict) else {}
        os_id = str(os_info.get("id") or "").lower()
        access = str(params.get("access") or "")
        self.device_info = {
            "id": device_id(dev), "name": str(getattr(dev, "name", "?")), "type": str(getattr(dev, "type", "?")),
            "os": " ".join(x for x in (str(os_info.get("name") or os_info.get("id") or ""), str(os_info.get("version") or "")) if x).strip() or None,
            "api_level": params.get("api-level"), "arch": params.get("arch"), "access": access or None,
        }
        self.signals.api_level = params.get("api-level") if isinstance(params.get("api-level"), int) else None
        self.signals.os_version = str(os_info.get("version")) if os_info.get("version") else None
        self.device_reachable = True
        if os_id and os_id != self.platform and not (os_id in ("linux", "ubuntu", "windows", "macos", "darwin") and str(getattr(dev, "type", "")) == "local"):
            raise HookCommandError(409, f"대상 플랫폼 불일치: 기기 OS {os_id} ≠ target.platform {self.platform}")
        if access == "jailed":
            raise JailedDeviceError(JAILED_TEXT)
        await asyncio.wait_for(self.driver.enumerate_processes(dev, "minimal"), timeout + 5)
        if self._device is not dev:
            self._device = dev
            try:
                self.driver.on_device_lost(dev, self._on_device_lost)
                self.driver.on_process_crashed(dev, self._on_process_crashed)
            except Exception as e:  # noqa: BLE001
                self._log(f"기기 신호 등록 실패: {type(e).__name__}: {e}", "warn")
        await self._resume_leftover(dev, float(getattr(cfg, "attach_timeout", 20)))
        return dev

    def _identifier(self) -> Any:
        extra = getattr(self.target, "extra", None) or {}
        process = extra.get("process") if isinstance(extra, dict) else None
        if isinstance(process, str) and re.fullmatch(r"[0-9]{1,10}", process.strip()):
            return int(process.strip())              # YAML 의 따옴표 pid ("12345") 는 프로세스명이 아니라 pid (RT-01)
        return process if process not in (None, "") else self.package

    async def _resolve_pid(self, dev: Any) -> tuple[int, str]:
        """attach 모드 대상 pid: extra.process(pid 또는 이름) 또는 패키지. 미실행이면 (0, name).

        - 정수 pid 는 프로세스 목록으로 생존을 확인한다: 사라진 pid 는 (0, pid) → waiting (지정 pid 종료 안내, RD-09).
        - 패키지가 기기 앱 목록에 없으면(frida 는 설치된 앱을 pid 0 으로 나열한다) app_installed=False → waiting 의 '패키지 미검출'
          안내 (local 백엔드는 앱 목록이 없으므로 미확인, RD-04).
        """
        assert self.driver is not None
        timeout = float(getattr(self.config, "attach_timeout", 20))
        ident = self._identifier()
        if isinstance(ident, int):
            if await self._pid_alive(dev, ident, timeout):
                self._pid_gone = None
                return ident, str(ident)
            self._pid_gone = ident
            return 0, str(ident)
        ident = str(ident)
        if ident != self.package:
            try:
                proc = await asyncio.wait_for(self.driver.get_process(dev, ident), timeout)
            except Exception as e:  # noqa: BLE001
                if exception_name(e) == "ProcessNotFoundError" and "ambiguous" not in str(e):
                    self._process_missing = ident        # 지정 프로세스명 미실행 → waiting 재확인 (RT-01); 중복 일치는 호출자가 error 로
                    return 0, ident
                raise
            self._process_missing = None
            return int(getattr(proc, "pid", 0)), str(getattr(proc, "name", ident))
        app = await self._package_app(dev, timeout)
        if app is not None:
            self.app_installed = True
            return int(getattr(app, "pid", 0) or 0), str(getattr(app, "name", None) or self.package)
        self.app_installed = None if str(getattr(dev, "type", "")) == "local" else False
        return 0, self.package

    async def _package_app(self, dev: Any, timeout: float) -> Any:
        """기기 앱 목록의 대상 패키지 (설치됐지만 미실행이면 pid 0, 목록에 없으면 None)."""
        assert self.driver is not None
        apps = await asyncio.wait_for(self.driver.enumerate_applications(dev, [self.package], "minimal"), timeout)
        return next((app for app in apps if str(getattr(app, "identifier", "")) == self.package), None)

    async def _pid_alive(self, dev: Any, pid: int, timeout: float) -> bool:
        """지정 pid 가 프로세스 목록에 있는지. 목록 조회 자체가 실패하면 살아 있다고 보고 attach 의 오류 처리에 맡긴다."""
        assert self.driver is not None
        try:
            procs = await asyncio.wait_for(self.driver.enumerate_processes(dev, "minimal"), timeout)
        except Exception:  # noqa: BLE001
            return True
        return any(int(getattr(p, "pid", -1) or -1) == int(pid) for p in procs)

    async def _list_aux_processes(self, dev: Any) -> None:
        assert self.driver is not None
        try:
            procs = await asyncio.wait_for(self.driver.enumerate_processes(dev, "minimal"), int(getattr(self.config, "attach_timeout", 20)))
        except Exception:  # noqa: BLE001
            return
        aux = sorted({str(getattr(p, "name", "")) for p in procs
                      if str(getattr(p, "name", "")).startswith(self.package + ":") and getattr(p, "pid", 0) != self.pid})
        if aux:
            self._log_once("aux-processes", f"보조 프로세스 {len(aux)}개 미계측: {', '.join(aux)} → target.extra.process 로 선택 가능")

    # ------------------------------------------------------------------ 부착·기동
    def _ensure_session_id(self, pid: int) -> None:
        """첫 부착 시 세션 id(같은 초 재시작이면 -n 접미사로 고유) 와 증적 기록기를 만든다. 그때 버퍼에 있는 이벤트(시작 시 복원·
        부착 전 가져오기)는 새 세션 id 를 받고 파일 증적과 함께 새 세션으로 이월된다 → 다음 재시작에서 이 세션만 복원해도 이전 관측이
        이어지고, 이전 세션 디렉터리는 정리할 수 있다."""
        if self.session_id:
            return
        self.session_id = unique_session_id(self.evidence_dir, pid, self.clock.now(), taken=self._used_session_ids)
        self._used_session_ids.add(self.session_id)
        self.writer = SessionWriter(self.evidence_dir, self.session_id, monotonic=self.clock.monotonic)
        self.writer.on_cap = self._on_writer_cap
        self._restore_done = True
        writer, events = self.writer, self.buffers.stored()
        for ev in events:
            if ev.session is None:
                ev.session = self.session_id
        self._carried = {ev.seq for ev in events}
        self._carry_events(writer, events)

    def _carry_events(self, writer: SessionWriter, events: list[HookEvent]) -> None:
        """복원·병합한 이벤트와 누적 폐기 수를 현재 세션에 순서대로 기록하고, 다른 세션의 파일을 가리키는 file 증적은 배경 작업으로 이월한다
        (부착과 앱 재개가 파일 수만큼 늦어지지 않게)."""
        for ev in events:
            writer.append(ev)
        for script in list(self.buffers.buffers):
            self._record_drops(writer, script)
        writer.flush_counts()
        writer.flush(force=True)
        files = [ev for ev in events if ev.kind == "file" and evidence_session_id(ev.path) not in (None, writer.session_id)]
        if files:
            self._spawn(self._carry_files(writer, files))

    async def _carry_files(self, writer: SessionWriter, files: list[HookEvent]) -> None:
        """file 증적 이월 (링크·복사는 워커 스레드): 옮긴 파일마다 이벤트의 경로를 바꾸고 evidence_path 줄을 남긴다. 옮기지 못했거나 종료로
        중단된 이벤트는 원본 세션의 경로를 유지하며, 그 원본 세션은 정리에서 제외된다."""
        try:
            for start in range(0, len(files), FILE_CARRY_BATCH):
                batch = files[start:start + FILE_CARRY_BATCH]
                moved = await asyncio.to_thread(writer.adopt_files, batch)
                for ev in batch:
                    if ev.seq in moved:
                        ev.path = moved[ev.seq]
                        writer.path_line(ev)
                writer.flush(force=True)
                for script in {ev.script for ev in batch}:
                    self.buffers.buffer(script).touch()
        except Exception as e:  # noqa: BLE001
            self._log(f"파일 증적 이월 오류: {type(e).__name__}: {e} → 원본 세션 경로 유지", "warn")

    def _on_writer_cap(self, filename: str) -> None:
        if filename == "files":
            self._log_once("cap:files", f"파일 증적 저장 합계 상한 초과 (세션당 {FILES_MAX_MIB} MiB) → 이후 파일 증적 저장 생략", "warn")
            return
        if filename == "copied":
            self._log_once("cap:copied", f"파일 증적 이월 복사 상한 초과 (세션당 {FILES_MAX_MIB} MiB) → 나머지는 원본 세션 경로 유지", "warn")
            return
        self._log_once(f"cap:{filename}", f"후킹 증적 파일 용량 상한 초과 ({filename}, {JSONL_MAX_MIB} MiB) → 이후 이벤트는 버퍼에만 유지", "warn")

    async def _attach(self, mode: str, *, new_session: bool) -> None:
        if self.driver is None or self._driver_error:
            self._set_state(HookState.ERROR, "frida 미설치", diagnostic=FRIDA_MISSING, log=f"후킹 서비스 오류: {FRIDA_MISSING}", level="error")
            return
        self._transition = "attach"
        self._effective_mode = mode
        for task in (self._wait_task, self._reconnect_task):
            if task is not None and not task.done() and task is not asyncio.current_task():
                task.cancel()
        try:
            self._set_state(HookState.CONNECTING, f"{self.package} ({mode})",
                            log=f"후킹 서비스 연결 시작: 기기 {self._device_label()}, 대상 {self.package}, 모드 {mode}")
            dev = await self._select_device()
            if mode == "spawn":
                await self._spawn_flow(dev)
            else:
                await self._attach_flow(dev)
        except asyncio.CancelledError:
            raise
        except HookCommandError as e:
            self._set_state(HookState.ERROR, self.detail, diagnostic=e.detail, log=f"후킹 서비스 오류: {e.detail}", level="error")
        except Exception as e:  # noqa: BLE001
            phase = getattr(e, "xraygun_phase", None) or ("spawn" if mode == "spawn" else "attach")
            self._handle_connect_failure(e, phase=phase)
        finally:
            self._transition = None

    def _mark_device_lost(self, reason: str = "device-lost") -> None:
        self.device_reachable = False
        self.detached_info = {"reason": reason, "reason_ko": DETACH_REASON_KO.get(reason, reason), "crash": None, "ts": _iso(self.clock.now())}

    def _handle_connect_failure(self, exc: BaseException, *, phase: str) -> None:
        """연결·부착 실패 → 상태. 작업 취소(OperationCancelledError) → idle, 기기 객체 소실(InvalidOperationError: device is gone) →
        detached(device-lost) + 재탐지, 그 밖은 failure_disposition (§4.11)."""
        name = exception_name(exc)
        if name == "OperationCancelledError":
            self._set_state(HookState.IDLE, "작업 취소", log=CANCELLED_TEXT)
            return
        if name == "InvalidOperationError" and SPAWN_BUSY not in str(exc):
            self._mark_device_lost()
            self._set_state(HookState.DETACHED, "기기 연결 끊김", diagnostic=DEVICE_LOST_TEXT, log=DEVICE_LOST_TEXT, level="warn")
            self._schedule_reconnect(reason="device-lost", count_attempt=False)
            return
        disposition = failure_disposition(exc)
        text = diagnose(exc, device_id=self._device_label(), host_version=self._host_version(), package=self.package,
                        attach_timeout=getattr(self.config, "attach_timeout", 20), phase=phase, attempt=self._attempt,
                        attempts_max=getattr(self.config, "reconnect_max", 0))
        if disposition == "error":
            self._set_state(HookState.ERROR, self.detail, diagnostic=text, log=f"후킹 서비스 오류: {text}", level="error")
            return
        if disposition == "server-wait":
            # frida-server 미응답: 기기는 닿으므로 시도 횟수를 소모하지 않는 느린 폴링으로 서버 기동을 기다린다 (RD-03)
            self.detached_info = {"reason": exception_name(exc), "reason_ko": text, "crash": None, "ts": _iso(self.clock.now())}
            wait_text = self._server_wait_text()
            self._set_state(HookState.DETACHED, text, diagnostic=f"{text}, {wait_text}", log=f"{text}, {wait_text}", level="warn")
            self._schedule_reconnect(reason="server-wait", count_attempt=False, poll=SERVER_WAIT_POLL_SECONDS)
            return
        # detached (백오프 재시도) / retry
        self.detached_info = {"reason": exception_name(exc), "reason_ko": text, "crash": None, "ts": _iso(self.clock.now())}
        self._set_state(HookState.DETACHED, text, log=text, level="warn")
        # 기기 미검출(InvalidArgumentError) 은 시도 횟수를 소모하지 않고, attach()/spawn() 자체의 실패(시간 초과·전송 오류)만 소모한다
        self._schedule_reconnect(reason="connect-failed", count_attempt=exception_name(exc) != "InvalidArgumentError")

    async def _attach_flow(self, dev: Any) -> None:
        assert self.driver is not None
        pid, name = await self._resolve_pid(dev)
        if pid <= 0:
            if getattr(self.config, "wait_for_app", True):
                self._enter_waiting()
                return
            await self._sleep(float(getattr(self.config, "attach_timeout", 20)))
            pid, name = await self._resolve_pid(dev)
            if pid <= 0:
                self._detach_app_not_running(log=f"대상 앱 미실행 ({self.package}) → 앱 실행 후 자동 부착 대기")
                return
        await self._attach_pid(dev, pid, name, stage="late")

    async def _attach_pid(self, dev: Any, pid: int, name: str, *, stage: str) -> None:
        assert self.driver is not None
        timeout = float(getattr(self.config, "attach_timeout", 20))
        await self._resume_leftover(dev, timeout)             # 기기를 선택한 뒤에 늦게 기동된 앱도 재개한 뒤에 부착한다
        session = None
        for attempt in range(1, PROCESS_RETRY_MAX + 1):
            try:
                session = await asyncio.wait_for(self.driver.attach(dev, pid), timeout)
                break
            except Exception as e:  # noqa: BLE001
                if exception_name(e) == "ProcessNotFoundError" and "ambiguous" not in str(e) and attempt < PROCESS_RETRY_MAX:
                    self._log(diagnose(e, attempt=attempt))
                    await self._sleep(1)
                    new_pid, name = await self._resolve_pid(dev)
                    if new_pid <= 0:
                        self._enter_waiting()
                        return
                    pid = new_pid
                    continue
                raise
        if session is None:
            self._enter_waiting()
            return
        self._bind_session(session, pid, name)
        self._ensure_session_id(pid)
        self._attachments.append({"pid": pid, "process": name, "stage": stage, "ts": _iso(self.clock.now()), "mode": "attach"})
        autorun = self._autorun_scripts(stage)
        self._set_state(HookState.CONNECTING, f"{name} pid {pid} (attach) 스크립트 적용 중",
                        log=f"후킹 세션 부착: pid {pid} ({name}) → 스크립트 {len(autorun)}개 적용 시작")
        await self._list_aux_processes(dev)
        self._attempt = 0
        await self._load_batch(autorun, stage, budget=float(getattr(self.config, "load_budget", 120)))
        if self._session is session:
            self._set_state(HookState.ATTACHED, f"{name} pid {pid} (attach)")
            self._after_loaded_all()
            self._start_run_last(stage)

    def _bind_session(self, session: Any, pid: int, name: str) -> None:
        assert self.driver is not None
        self._session = session
        if self._asleep_task is not None:                # 이전 세션에서 앱이 깨어나기를 기다리던 작업: 새 세션은 처음부터 다시 적용한다
            self._asleep_task.cancel()
            self._asleep_task = None
        self._app_asleep = False
        for rt in self.runtimes.values():
            rt.asleep = False
        self._script_gate = ScriptGate()                 # 닫힌 세션에서 응답 없는 적용이 새 세션의 해제를 막지 않는다
        self.pid = pid
        self.process = name
        self._attached_mono = self.clock.monotonic()
        self._attached_wall = self.clock.now()
        self._first_evidence_mono = None
        self.detached_info = None
        self.probe_active = False
        self._probe_loaded_mono = None
        self._version_checked = False
        try:
            self.driver.on_detached(session, self._on_detached_factory(session))
        except Exception as e:  # noqa: BLE001
            self._log(f"세션 신호 등록 실패: {type(e).__name__}: {e}", "warn")

    async def _spawn_flow(self, dev: Any) -> None:
        assert self.driver is not None
        timeout = float(getattr(self.config, "attach_timeout", 20))
        ident = self._identifier()
        program = self.package
        if not isinstance(ident, int) and str(ident) != self.package:
            self._log_once("spawn-selector", SPAWN_SELECTOR_TEXT.format(process=ident, package=self.package))
        aux = dict(getattr(self.config, "spawn_aux", None) or {})
        if self._stopping:
            return
        try:
            pid = await self._spawn_app(dev, program, aux, timeout)
            if self._stopping:
                return
            try:
                await self._observe_spawned(dev, pid, program, timeout)
            except Exception:
                self._effective_mode = "attach"       # 앱은 이미 기동됨: 기기 재연결 때 다시 기동하지 않는다
                raise
        finally:
            await self._release_suspended("기동 후 부착 실패")

    async def _spawn_app(self, dev: Any, program: str, aux: dict[str, Any], timeout: float) -> int:
        """앱 기동 → pid. 기동 요청은 취소해도 기기에서는 끝까지 처리되어 앱이 일시 정지 상태로 남으므로(frida-server 로 확인) 취소하지 않는다:
        기다리던 쪽이 시간 초과·취소로 먼저 끝나면 늦게 받은 pid 를 바로 재개한다. 연결이 끊겨 응답을 받지 못하면 pid 를 모르므로
        _lost_spawns 에 남기고, 다시 연결되면 패키지로 찾아 재개한다(_resume_leftover)."""
        abandoned, here, before = False, device_id(dev), self.pid

        async def call() -> int:
            assert self.driver is not None
            self._spawning.append(here)
            try:
                pid = int(await self.driver.spawn(dev, program, **aux))
            except asyncio.CancelledError:                # 서버가 모든 작업을 취소함(Ctrl-C 재입력): 기기는 기동을 마친다
                self._lost_spawns[here] = LostSpawn(self.clock.monotonic(), before)
                raise
            except Exception as e:
                # 이전 기동이 아직 끝나지 않아 거절된 요청(already in progress)은 응답을 받은 것이다: 이전 요청이 앱을 맡는다
                if (connection_lost(e) or exception_name(e) == "InvalidOperationError") and SPAWN_BUSY not in str(e):
                    self._lost_spawns[here] = LostSpawn(self.clock.monotonic(), before)
                    self._watch_leftover()
                    self._log(f"앱 기동 응답 유실 (연결 끊김) → 재연결 시 재개, {STUCK_HINT}", "warn")
                if abandoned:                         # 결과를 받을 쪽이 없다
                    return 0
                raise
            finally:
                self._spawning.remove(here)
            self._last_spawned = pid
            self._resumed.discard((here, pid))
            self._lost_spawns.pop(here, None)         # 새로 기동하면 이전 프로세스는 기기가 종료한다
            if abandoned or self._stopping:
                await self._release_spawned(dev, pid, "기동 후 종료 요청" if self._stopping else "기동 대기 종료 뒤 기동 완료")
            else:
                self._suspended = (dev, pid)
            return pid

        try:
            return await asyncio.wait_for(asyncio.shield(self._keep(call())), timeout)
        except BaseException:
            abandoned = True
            raise

    async def _observe_spawned(self, dev: Any, pid: int, program: str, timeout: float) -> None:
        """기동한 앱에 부착 → 초기화 전 스크립트 적용 → 재개. 재개 전에 끝나면 앱을 재개한다. 부착한 뒤의 실패(재개 실패 포함)는 세션을 닫는다:
        멈춘 앱에 세션을 남기면 관측이 없는 것을 '미관측' 근거로 쓰게 된다."""
        assert self.driver is not None
        try:
            session = await asyncio.wait_for(self.driver.attach(dev, pid), timeout)
        except Exception as e:
            raise _with_phase(e, "attach")                # 진단은 기동이 아니라 부착 실패로
        self._bind_session(session, pid, program)
        if self._stopping:                                # 세션은 stop() 이 분리한다
            return
        try:
            await self._load_and_resume(dev, session, pid, program, timeout)
        except Exception as e:
            if self._session is not session:              # 그사이 세션이 끊김: 앱 재개와 재접속은 분리 처리가 이미 시작함
                return
            await self._release_suspended("기동 후 재개 실패" if getattr(e, "xraygun_phase", None) == "resume" else "기동 후 스크립트 적용 중단")
            await self._teardown_session(reason_log=None)
            raise

    async def _load_and_resume(self, dev: Any, session: Any, pid: int, program: str, timeout: float) -> None:
        assert self.driver is not None
        self._ensure_session_id(pid)
        self._attachments.append({"pid": pid, "process": program, "stage": "early", "ts": _iso(self.clock.now()), "mode": "spawn"})
        autorun = self._autorun_scripts("early")
        self._set_state(HookState.SPAWNED, f"{program} pid {pid} (spawn)", log=f"앱 기동(일시 정지): pid {pid} → 초기화 전 스크립트 {len(autorun)}개 적용")
        grace = float(getattr(self.config, "resume_grace", 7))
        started = self.clock.monotonic()
        loaded = await self._load_batch(autorun, "early", budget=grace, resume_pid=pid)
        if self._session is not session or self._stopping:
            return
        elapsed_ms = int((self.clock.monotonic() - started) * 1000)
        try:
            await asyncio.wait_for(self.driver.resume(dev, pid), timeout)
        except Exception as e:
            if not not_suspended(e):
                raise _with_phase(e, "resume")
            self._log(f"앱 재개 실패: {diagnose(e)}", "warn")
        self._suspended = None
        self._resumed.add((device_id(dev), pid))
        if self._session is not session or self._stopping:
            return
        self._attempt = 0
        self._set_state(HookState.ATTACHED, f"{program} pid {pid} (spawn)",
                        log=f"앱 재개: pid {pid} (스크립트 {loaded}/{len(autorun)} 적용, {elapsed_ms}ms)")
        self._after_loaded_all()
        self._start_run_last("late")

    def _keep(self, coro: Any) -> asyncio.Task:
        """앱 기동·재개 작업 생성: 부른 작업의 취소와 무관하게 끝까지 실행되고 stop() 이 완료를 기다린다."""
        assert self.loop is not None
        task = self.loop.create_task(coro)
        self._app_tasks.add(task)
        task.add_done_callback(self._app_tasks.discard)
        return task

    def _start_release(self, why: str) -> asyncio.Task | None:
        """아직 재개하지 않은 앱이 있으면 재개 작업을 한 번만 띄운다."""
        held, self._suspended = self._suspended, None
        if held is None or self.loop is None or self.loop.is_closed():
            return None
        self._stuck_apps.add((device_id(held[0]), held[1]))        # 작업이 시작되기 전에 취소되어도 남은 앱으로 기억한다
        return self._keep(self._release_spawned(held[0], held[1], why))

    async def _release_suspended(self, why: str) -> None:
        task = self._start_release(why)
        if task is not None:
            await asyncio.shield(task)

    async def _release_spawned(self, dev: Any, pid: int, why: str) -> None:
        """기동(spawn)한 앱을 일시 정지 상태로 남기지 않는다: 재개하고, 기기가 재개를 거절하면 종료한다. 연결 끊김·시간 초과는 요청이 처리됐는지
        알 수 없으므로 종료하지 않는다(이미 재개된 앱을 종료하게 된다). 이때는 _stuck_apps 에 남겨 다음 연결에서 재개한다:
        frida-server 는 접속이 끊겨도 앱을 정지 상태로 붙잡고 있고, 새 접속의 재개 요청을 받는다."""
        assert self.driver is not None
        app = (device_id(dev), pid)
        self._stuck_apps.add(app)                         # 확인 전에 새로 연결한 쪽(_resume_leftover)도 재개할 수 있게 먼저 기록
        failure = ""
        for _ in range(2):                                # 연결 끊김은 한 번 더: 다음 요청은 새 연결로 나간다
            try:
                await asyncio.wait_for(self.driver.resume(dev, pid), RELEASE_TIMEOUT)
            except asyncio.TimeoutError:                  # 요청은 전송됨: 응답이 늦을 뿐이면 기기가 재개한다
                failure = f"재개 응답 없음 ({RELEASE_TIMEOUT:.0f}초) → {STUCK_HINT}"
                break
            except Exception as e:  # noqa: BLE001
                if not_suspended(e):
                    self._stuck_apps.discard(app)
                    return
                if exception_name(e) not in NO_ANSWER_ERRORS:
                    if app not in self._stuck_apps or await self._kill_refused(dev, pid, why):     # 그사이 새 연결에서 재개했으면 종료하지 않는다
                        self._stuck_apps.discard(app)
                    else:
                        self._watch_leftover()
                    return
                failure = f"재개 불가 (연결 끊김) → 재연결 시 재개, {STUCK_HINT}"
            else:
                self._stuck_apps.discard(app)
                self._resumed.add(app)
                self._log(f"{why} → 일시 정지 프로세스 재개 (pid {pid})", "warn")
                return
        if app in self._stuck_apps and not self._stopping:                       # 종료 중에는 _settle_app 이 마지막 결과를 알린다
            self._log(f"{why}, {failure} (pid {pid})", "error")
            self._watch_leftover()

    async def _kill_refused(self, dev: Any, pid: int, why: str) -> bool:
        """기기가 재개를 거절한 앱을 종료한다 → 정지된 앱이 더는 없으면 True."""
        assert self.driver is not None
        try:
            await asyncio.wait_for(self.driver.kill(dev, pid), RELEASE_TIMEOUT)
        except Exception as e:  # noqa: BLE001
            if not not_suspended(e):
                if not self._stopping:                    # 종료 중에는 _settle_app 이 마지막 결과를 알린다
                    self._log_once(f"stuck:{pid}", f"{why}, 재개·종료 불가 → {STUCK_HINT} (pid {pid})", "error")
                return False
        else:
            self._log(f"{why}, 재개 불가 → 일시 정지 프로세스 종료 (pid {pid})", "warn")
        return True

    def _leftover(self) -> set[str]:
        """재개를 확인하지 못한 앱이 있는 기기의 id."""
        return {device for device, _pid in self._stuck_apps} | set(self._lost_spawns)

    async def _resume_app(self, dev: Any, pid: int, timeout: float, *, own: bool) -> bool:
        """새 연결에서의 재개 요청 → 재개했거나 거절되어 종료했으면 True, 정지된 앱이 아니면 False. 응답을 받지 못하면 예외로 올려 멈춘 앱에
        부착하지 않고 다시 시도하게 한다. own=False(기동한 기기와 id 가 다름)면 거절되어도 종료하지 않는다."""
        assert self.driver is not None
        try:
            await asyncio.wait_for(self.driver.resume(dev, pid), timeout)
        except Exception as e:
            if not_suspended(e):
                return False
            if isinstance(e, asyncio.TimeoutError) or exception_name(e) in NO_ANSWER_ERRORS:
                raise _with_phase(e, "resume")
            if not own:
                return False
            if not await self._kill_refused(dev, pid, "재연결"):
                raise _with_phase(e, "resume")
        else:
            app = (device_id(dev), pid)
            if app not in self._resumed:                  # 겹친 요청이 먼저 재개했으면 한 번만 남긴다
                self._resumed.add(app)
                self._log(f"재연결 → 일시 정지 프로세스 재개 (pid {pid})", "warn")
        return True

    async def _resume_leftover(self, dev: Any, timeout: float) -> None:
        """이전 연결에서 재개를 확인하지 못한 앱을 재개한다. 같은 기기가 다른 id 로 돌아올 수 있으므로(USB 시리얼 → 무선 adb 주소) id 가 달라도
        요청하고, 응답이 없으면 멈춘 앱에 부착하지 않게 예외로 올린다. 다른 기기는 기동하지 않은 pid 를 거절할 뿐이고, 그 답으로는 남은 앱을 지우지
        않는다."""
        here = device_id(dev)
        for device in sorted(self._leftover(), key=lambda name: (name != here, name)):       # 이 기기에서 기동한 앱부터 확인한다
            for app in sorted(self._stuck_apps):
                if app[0] == device and (await self._resume_app(dev, app[1], timeout, own=device == here) or device == here):
                    self._stuck_apps.discard(app)
            await self._resume_lost(dev, device, timeout)

    async def _resume_lost(self, dev: Any, device: str, timeout: float) -> None:
        """기기 device 에서 기동 응답을 잃어 pid 를 모르는 앱을 dev 에서 패키지로 찾아 재개한다(target.extra.process 는 부착 대상일 뿐이고 기동하는
        앱은 항상 패키지). 기기가 기동을 아직 마치지 않아 앱이 없거나 이전 앱이 보일 수 있으므로 SPAWN_SETTLE_SECONDS 까지는 재개에 성공해야 끝낸다."""
        lost, own, asked = self._lost_spawns.get(device), device == device_id(dev), self.clock.monotonic()
        if lost is None:
            return
        try:
            app = await self._package_app(dev, timeout if own else min(timeout, RELEASE_TIMEOUT))
        except Exception:
            if own:
                raise
            return                                        # 다른 기기의 앱을 찾는 요청일 뿐이므로 이 기기의 부착은 계속한다
        if self._lost_spawns.get(device) is not lost or device_id(dev) in self._spawning:
            return                                        # 기다리는 사이 새로 기동함: 이 pid 는 스크립트를 적용 중인 앱일 수 있다
        pid = int(getattr(app, "pid", 0) or 0)
        other = pid <= 0 or pid in (lost.before, self._last_spawned) or (device_id(dev), pid) in self._resumed      # 이전 앱이나 다른 앱
        done = not other and await self._resume_app(dev, pid, timeout, own=own)
        # 다른 기기에서 전에 기동한 앱이면 효과 없이 성공하므로, 다른 기기의 답으로는 기록을 지우지 않는다
        if self._lost_spawns.get(device) is lost and own and (done or asked - lost.at > SPAWN_SETTLE_SECONDS):
            del self._lost_spawns[device]

    async def _find_leftover_device(self, where: str) -> Any:
        """앱을 기동한 기기를 id 로 찾는다. 그 id 의 기기가 없으면 설정대로 찾는다 (같은 기기가 다른 id 로 돌아온 경우)."""
        try:
            return await self._find_device(LOOKUP_TIMEOUT, LOOKUP_TIMEOUT, known=where)
        except Exception as e:
            if exception_name(e) != "InvalidArgumentError" or getattr(self.config, "remote", None) or getattr(self.target, "device", None):
                raise
        return await self._find_device(LOOKUP_TIMEOUT, LOOKUP_TIMEOUT)

    async def _release_leftover(self, until: float = 0.0, timeout: float = 0.0) -> None:
        """재접속을 기다리지 않고 앱을 기동한 기기에 재개를 요청한다 (분리 요청, 종료, 재접속하지 않는 상태). 실패하면 기기를 새로 찾아 한 번 더
        요청한다. until(루프 시각)을 주면 그때까지 되풀이한다: 끊긴 연결이 곧 돌아오거나, 응답을 잃은 기동이 그사이 끝날 수 있다."""
        loop = asyncio.get_running_loop()
        found = {} if self._device is None else {device_id(self._device): self._device}
        while self._leftover():
            stale = False                                 # 쓰던 기기 객체의 요청이 실패함 → 바로 새로 찾아 요청한다
            for where in sorted(self._leftover()):
                dev = found.pop(where, None)
                used = dev is not None
                try:
                    if dev is None:
                        dev = await self._find_leftover_device(where)
                    await self._resume_leftover(dev, max(timeout, RELEASE_TIMEOUT))
                    if device_id(dev) == where:           # 설정대로 찾은 다른 기기면 다음에도 이 기기부터 찾는다
                        found[where] = dev
                except Exception as e:  # noqa: BLE001 - 결과는 남은 앱으로 판단한다
                    stale = stale or (used and not isinstance(e, asyncio.TimeoutError))
            if stale:
                continue
            if loop.time() + LOST_SPAWN_POLL >= until:
                return
            await asyncio.sleep(LOST_SPAWN_POLL)

    def _watch_leftover(self) -> None:
        """재개하지 못한 앱이 남음 → 연결이 돌아오는지 지켜보는 작업을 띄운다."""
        if not self._stopping and (self._leftover_task is None or self._leftover_task.done()):
            self._leftover_task = self._spawn(self._leftover_loop(), loop_task=True)

    async def _leftover_loop(self) -> None:
        """부착·재접속이 돌지 않는 동안(분리 요청, 오류, hooks.reconnect: false, 다른 프로세스에 부착됨)과 재접속을 기다리는 동안(최대 60초)에도
        남은 앱을 재개한다. 앱을 기동한 기기에서 앱을 기다리는 동안에는 _wait_loop 가 재개한다."""
        while self._leftover() and not self._stopping:
            await self._sleep(LEFTOVER_POLL_SECONDS)
            waiting = self._wait_task is not None and not self._wait_task.done() and self._leftover() == {device_id(self._device)}
            if self._transition is None and not waiting:          # 기다리는 명령이 없으므로 응답이 느린 기기도 부착할 때만큼 기다린다
                await self._release_leftover(timeout=float(getattr(self.config, "attach_timeout", 20)))

    async def _settle_app(self) -> None:
        """종료 전 앱 정리: 일시 정지된 앱의 재개를 요청하고, 진행 중인 기동·재개를 STOP_APP_TIMEOUT 까지 기다린다. 그 결과를 포함해 재개하지 못한
        앱이 남으면 그 시간 안에서 다시 요청하고, 그래도 확인하지 못하면 알린다."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + STOP_APP_TIMEOUT
        until = deadline - LOOKUP_TIMEOUT                 # 마지막 요청의 응답을 기다릴 시간을 남긴다
        release = self._start_release("기동 후 종료 요청")
        pending: set[asyncio.Task] = set()
        while not pending:
            if self._leftover() and (release is None or release.done()) and loop.time() + LOST_SPAWN_POLL < until:
                release = self._keep(self._release_leftover(until))
            if not self._app_tasks:
                break
            _done, pending = await asyncio.wait(set(self._app_tasks), timeout=max(0.0, deadline - loop.time()))
        if pending:
            self._log(f"앱 기동·재개 응답 없음 ({STOP_APP_TIMEOUT:.0f}초) → {STUCK_HINT}", "error")
            for task in pending:
                task.cancel()
        elif self._leftover():
            pids = f" (pid {', '.join(str(pid) for _device, pid in sorted(self._stuck_apps))})" if self._stuck_apps else ""
            self._log(f"종료 전 앱 재개 미확인 → {STUCK_HINT}{pids}", "error")

    def _waiting_detail(self) -> tuple[str, str]:
        """waiting 상태의 (detail, 로그): 지정 pid 소멸 / 지정 프로세스명 미실행 / 패키지 미검출 / 앱 미실행."""
        if self._pid_gone is not None:
            return f"pid {self._pid_gone} 종료", PID_GONE_TEXT.format(pid=self._pid_gone)
        if self._process_missing:
            return f"{self._process_missing} 미실행 (지정 프로세스)", PROCESS_MISSING_TEXT.format(process=self._process_missing)
        if self.app_installed is False:
            return (f"{self.package} 미검출 (미설치 또는 패키지명 오타)",
                    PACKAGE_MISSING_TEXT.format(package=self.package) + " → 설치·실행 후 자동 부착 (3초 주기 재확인)")
        return f"{self.package} 미실행", f"대상 앱 미실행 ({self.package}) → 기기에서 앱 실행 후 자동 부착 (3초 주기 재확인)"

    def _server_wait_text(self) -> str:
        """frida-server 대기 안내: hooks.reconnect 가 꺼져 있으면 폴링이 예약되지 않으므로 수동 재시도를 안내한다 (RT-02)."""
        return SERVER_WAIT_TEXT if getattr(self.config, "reconnect", True) else SERVER_WAIT_MANUAL_TEXT

    def _detach_app_not_running(self, *, log: str | None) -> None:
        """hooks.wait_for_app: false → waiting 대신 detached 에서 백오프 주기로 재탐지한다 (시도 미소모, RT-04). 상태 줄은 waiting 과 같은 사유."""
        detail, _log = self._waiting_detail()
        self.detached_info = {"reason": "app-not-running", "reason_ko": "앱 미실행", "crash": None, "ts": _iso(self.clock.now())}
        self._set_state(HookState.DETACHED, detail, log=log)
        self._schedule_reconnect(reason="app-not-running", count_attempt=False)

    def _enter_waiting(self) -> None:
        if not getattr(self.config, "wait_for_app", True):
            # 설정이 waiting 을 금지하면 detached + 백오프 재탐지 (RT-04)
            self._detach_app_not_running(log=None)
            self._log_once("app-not-running-backoff", APP_NOT_RUNNING_BACKOFF_TEXT.format(package=self.package, cap=RECONNECT_BACKOFF_CAP))
            return
        self.waiting_since = _iso(self.clock.now())
        detail, log = self._waiting_detail()
        self._set_state(HookState.WAITING, detail, log=log)
        self.waiting_since = _iso(self.clock.now())
        if self._wait_task is None or self._wait_task.done():
            self._wait_task = self._spawn(self._wait_loop(), loop_task=True)

    async def _wait_loop(self) -> None:
        """waiting: 3초 주기로 앱 프로세스를 재확인 (무제한, 재부착 시도 횟수 미소모)."""
        while not self._stopping and self.state == HookState.WAITING:
            await self._sleep(WAIT_POLL_SECONDS)
            if self._stopping or self.state != HookState.WAITING or self._device is None:
                return
            try:
                if self._leftover():                       # 지정 프로세스를 기다리는 동안에도 기동한 앱은 재개한다
                    await self._resume_leftover(self._device, float(getattr(self.config, "attach_timeout", 20)))
                pid, name = await self._resolve_pid(self._device)
            except Exception as e:  # noqa: BLE001
                name_ = exception_name(e)
                if name_ in WAIT_LOSS_ERRORS:
                    self._on_wait_lost("device-lost" if name_ in ("InvalidArgumentError", "InvalidOperationError") else "connection-terminated")
                    return
                if getattr(e, "xraygun_phase", None) == "resume":     # 앱은 있지만 재개되지 않음: '앱 미실행' 으로 남기지 않는다
                    self._handle_connect_failure(e, phase="resume")
                    return
                continue
            if pid <= 0:
                detail, log = self._waiting_detail()
                if detail != self.detail:                  # 미검출 → 설치됨(미실행) 같은 변화는 상태 줄과 로그로 알린다
                    self._set_state(HookState.WAITING, detail, log=log)
                continue
            if pid > 0:
                self._log(f"앱 프로세스 탐지: pid {pid} → 부착 시작")
                self._transition = "attach"
                try:
                    await self._attach_pid(self._device, pid, name, stage="late")
                except asyncio.CancelledError:
                    raise
                except Exception as e:  # noqa: BLE001
                    self._handle_connect_failure(e, phase=getattr(e, "xraygun_phase", None) or "attach")
                finally:
                    self._transition = None               # 부착 직전에 앱이 종료되어 다시 대기 상태면 재확인을 계속한다

    def _on_wait_lost(self, reason: str) -> None:
        """waiting 중 기기·frida-server 연결 소실 → detached + 재탐지 예약 (시도 미소모). 앱 실행·frida-server 재기동을 다시 감지한다."""
        if self._stopping or self.state != HookState.WAITING:
            return
        self._mark_device_lost(reason)
        self._set_state(HookState.DETACHED, "기기 연결 끊김", log=DEVICE_LOST_TEXT, level="warn")
        self._schedule_reconnect(reason=reason, count_attempt=False)

    def _autorun_scripts(self, stage: str, *, run_last: bool = False) -> list[ScriptRuntime]:
        """autorun 집합: observe/custom(autorun) → 우선순위·이름순. probe/technique 는 제외 (run_last·수동), 운영자가 해제한 스크립트도
        제외. run_last=True 면 머리말 run_last 스크립트만 (관측 스크립트 적용 완료·프로브 게이트 뒤에 적용)."""
        disabled = set(getattr(self.config, "disabled", None) or [])
        out = []
        for rt in list(self.runtimes.values()):
            meta = rt.meta
            if meta.disabled or meta.name in disabled or not meta.applies_to(self.platform) or not meta.autorun:
                continue
            if meta.mode in ("probe", "technique") or rt.manual_unloaded:
                continue
            if rt.state in ("loaded", "loading") or bool(meta.run_last) != run_last:
                continue
            out.append(rt)
        return sorted(out, key=lambda r: (r.meta.priority, r.meta.name))

    def _start_run_last(self, stage: str) -> None:
        if not self._autorun_scripts(stage, run_last=True):
            return
        if self._run_last_task is not None and not self._run_last_task.done():
            return
        self._run_last_task = self._spawn(self._run_last_loop(stage), loop_task=True)

    async def _run_last_loop(self, stage: str) -> None:
        """머리말 run_last 스크립트: 관측 스크립트 로드 완료(probe_gate) 뒤 순차 적용 (§4.5)."""
        while not self._stopping and not self.probe_gate():
            if self._session is None:
                return
            await self._sleep(RUN_LAST_POLL_SECONDS)
        for rt in self._autorun_scripts(stage, run_last=True):
            if self._stopping or self._session is None:
                return
            await self._load_script(rt, stage)
        self._publish_status()

    async def _load_batch(self, runtimes: list[ScriptRuntime], stage: str, *, budget: float, resume_pid: int | None = None) -> int:
        """순차 로드를 작업으로 띄우고 budget(초, 주입 시계 기준) 까지만 기다린다. 넘기면 나머지는 백그라운드로 계속되고
        상태는 호출자가 attached 로 바꾼다. 반환: 예산 안에 완료된 수."""
        if not runtimes:
            return 0
        progress = {"done": 0}

        async def loader() -> None:
            for rt in runtimes:
                if self._session is None or self._stopping:
                    return
                await self._load_script(rt, stage)
                progress["done"] += 1
                if rt.asleep:                             # 멈춘 앱에는 나머지도 넣지 못한다: 하나씩 25초를 기다리지 않고 함께 대기
                    for other in runtimes[progress["done"]:]:
                        if other.state not in ("loaded", "loading"):
                            self._wait_for_app(other)
                    break
            self._publish_status()

        task = self._spawn(loader(), loop_task=True)
        if task is None:
            return 0
        self._load_task = task                            # 세션을 닫으면(분리·종료·버전 불일치) 바로 취소된다
        started = self.clock.monotonic()
        while not task.done():
            remaining = float(budget) - (self.clock.monotonic() - started)
            if remaining <= 0:
                break
            await self._sleep(min(0.25, remaining))
        if not task.done():
            pending = [r for r in runtimes[progress["done"]:]]
            if resume_pid is not None:
                self._log(f"재개 후 적용: {', '.join(r.meta.name for r in pending)}")
            else:
                self._log(LOAD_BUDGET_LOG.format(n=len(pending)), "warn")
        return progress["done"]

    def _wait_for_app(self, rt: ScriptRuntime) -> bool:
        """멈춘 앱에 적용하지 못한 스크립트를 대기로 둔다. 반환값은 적용 여부(항상 False)."""
        rt.state, rt.error, rt.asleep = "pending", APP_ASLEEP_TEXT, True
        self._app_asleep = True
        if self._asleep_task is None or self._asleep_task.done():
            self._log(APP_ASLEEP_TEXT, "warn")
            self._asleep_task = self._spawn(self._retry_asleep(), loop_task=True)
        return False

    async def _retry_asleep(self) -> None:
        """앱이 응답할 때까지 하나만 다시 시도하고, 응답하면 대기 중인 나머지를 이어서 적용한다."""
        session, applied = self._session, 0
        try:
            while not self._stopping:
                await self._sleep(ASLEEP_RETRY_SECONDS)
                waiting = [rt for rt in self.runtimes.values() if rt.asleep and rt.state == "pending" and not rt.manual_unloaded]
                for rt in sorted(waiting, key=lambda r: (r.meta.priority, r.meta.name)):
                    if self._session is not session or self._stopping:
                        return
                    if rt.state != "pending":             # 기다리는 사이 다른 요청이 적용함
                        continue
                    applied += await self._load_script(rt, "late")
                    if rt.asleep:
                        break
                    if self._session is session:
                        self._app_asleep = False
                else:
                    if applied:
                        self._log(f"앱 응답 확인 → 대기하던 스크립트 {applied}개 적용")
                    return
        finally:
            if self._asleep_task in (None, asyncio.current_task()):
                self._app_asleep = False
                self._publish_status()

    def _merged_params(self, rt: ScriptRuntime) -> dict[str, Any]:
        """머리말 params < hooks.params[name] < 체크리스트 스펙 args(결정적 병합) < 운영자·플러그인 지정 params."""
        merged: dict[str, Any] = dict(rt.meta.params)
        cfg_params = getattr(self.config, "params", None) or {}
        if isinstance(cfg_params, dict) and isinstance(cfg_params.get(rt.meta.name), dict):
            merged.update(cfg_params[rt.meta.name])
        merged.update(self._spec_args.get(rt.meta.name) or {})
        merged.update(rt.params or {})
        # 머리말 params 가 pii_markers 를 선언한 스크립트(sdk_data_*)에는 traffic.pii_markers(서비스 markers)를 넘긴다:
        # hooks.params·스펙 args 가 값을 주지 않았을 때만. 호스트 측 처리는 marker 태그를 붙이지 못하므로 값 자체가 필요하다
        if "pii_markers" in rt.meta.params and self.markers and not merged.get("pii_markers"):
            merged["pii_markers"] = list(self.markers)
        return merged

    def _init_const(self, rt: ScriptRuntime, stage: str) -> dict[str, Any]:
        return {"params": self._merged_params(rt), "script": rt.meta.name, "session": self.session_id, "stage": stage,
                "platform": self.platform, "package": self.package, "apiLevel": self.signals.api_level, "osVersion": self.signals.os_version,
                "frida": self._host_version(), "maxEvents": int(getattr(self.config, "max_events", 5000)),
                "mask": "off" if self.mask_mode == "off" else "full"}

    async def _load_script(self, rt: ScriptRuntime, stage: str, *, deadline: float | None = None, bridge_mode: str | None = None,
                           reload: bool = False) -> bool:
        """스크립트 1개 적용. reload=True 는 적용된 스크립트를 내리고 다시 적용한다.

        이미 로드 중·로드됨이면 바로 돌아간다 (첫 await 전에 동기적으로 loading 을 선점하므로 백그라운드 로더·플러그인 요청·명령이 같은
        스크립트를 두 번 만들지 않는다). 해제와는 겹치지 않는다: 해제는 뒤에 적용한 스크립트를 내렸다가 다시 적용하므로 그 사이에 다른
        적용이 끼어들면 훅 순서가 어긋나 앱이 종료된다. 오류 상태로 남은 이전 인스턴스는 훅을 쥐고 있을 수 있어 먼저 내린다.
        """
        session, gate = self._session, self._script_gate
        if session is None:
            return False
        if not reload and rt.state in ("loading", "loaded"):
            return rt.state == "loaded"
        rt.state = "loading"
        async with gate.applying() if rt.handle is None else gate.unloading():
            if self._session is session and rt.handle is not None:
                await self._take_down(rt, "loading")
            if self._session is not session:              # 차례를 기다리는 사이 세션이 닫힘: 상태는 닫은 쪽이 정한다
                return False
            applied = await self._apply_script(rt, stage, deadline=deadline, bridge_mode=bridge_mode)
        if rt.load_hung:
            async with gate.unloading():
                if self._session is session and rt.load_hung and rt.handle is not None:
                    await self._take_down(rt, "error")
        return applied

    async def _apply_script(self, rt: ScriptRuntime, stage: str, *, deadline: float | None = None, bridge_mode: str | None = None) -> bool:
        """(_script_gate 안에서) create → load → init. 실패는 rt.state=error 와 로그로 남기고, 우회 스크립트이면 판정 보류 표시도 거둔다."""
        session = self._session
        applied = await self._create_and_load(rt, stage, deadline=deadline, bridge_mode=bridge_mode)
        if not applied and self._session is session:
            self._drop_bypass(rt)
        return applied

    def _drop_bypass(self, rt: ScriptRuntime) -> None:
        if rt.meta.name in self.bypass_active:
            self.bypass_active.remove(rt.meta.name)

    async def _create_and_load(self, rt: ScriptRuntime, stage: str, *, deadline: float | None, bridge_mode: str | None) -> bool:
        assert self.driver is not None
        session = self._session
        meta = rt.meta
        host = self._host_version()
        if host != "?" and not frida_requirement_ok(meta.frida, host):
            rt.state, rt.error = "error", f"Frida 버전 요구 미충족 ({meta.frida}) → 스크립트 건너뜀"
            self._log(f"{rt.error}: {meta.name}", "warn")
            return False
        lint_errors = [i.message for i in (rt.issues or []) if i.level == "error"]
        if lint_errors:
            # lint 오류(구문 오류·치환하지 않은 템플릿 자리표시자·관측 모드의 finding) 스크립트는 자동 적용·플러그인 요청에서도 적용하지 않는다:
            # 구문은 맞아도 아무것도 관측하지 못한 채 증적 파일만 남긴다 (E2E-05). 수동 load 는 ensure/command 에서 422 로 거부된다
            rt.state, rt.error = "error", lint_errors[0]
            self._log_once(f"lint-error:{meta.name}:{meta.sha256}", f"자동 적용 제외 (lint 오류 {len(lint_errors)}건): {meta.name} → xraygun hooks lint 로 확인", "warn")
            return False
        timeout = float(meta.timeout or getattr(self.config, "script_timeout", 30))
        if deadline is not None:
            timeout = max(0.05, min(timeout, float(deadline)))
        rt.state, rt.error, rt.stage, rt.hello_seen, rt.asleep = "loading", None, stage, False, False
        rt.progress, rt.covered_mono = None, None            # 이전 적용의 훅 결과를 새 적용의 관측 근거로 쓰지 않는다
        rt.bridges_loaded, rt.load_hung = [], False
        # 브리지 없이 적용했다가 자동 주입으로 바꾼 스크립트는 이후 재적용에서도 브리지를 받는다
        mode = bridge_mode or ("lazy" if rt.bridge_retry_done else getattr(self.config, "bridges", "lazy"))
        if mode in ("lazy", "prepend") and not self._bridges.available:
            mode = "none"                                   # 번들 없음 (§4.6 3단계): 접근 시 ReferenceError → 번들 없음 오류로 표시
        rt.bridge_mode = mode
        init = self._init_const(rt, stage)
        try:
            source, offset = assemble_source(meta, meta.source, self.config, init, bundles=self._bridges, platform=self.platform, bridge_mode=mode)
        except Exception as e:  # noqa: BLE001
            rt.state, rt.error = "error", f"스크립트 조립 실패: {type(e).__name__}: {e}"
            self._log(f"{rt.error}: {meta.name}", "warn")
            return False
        rt.line_offset = offset
        runtime = getattr(self.config, "runtime", "default")
        try:
            script = await asyncio.wait_for(self.driver.create_script(session, source, script_resource_name(meta.name), runtime), timeout)
        except asyncio.TimeoutError:
            if self._session is not session:              # 닫힌 세션의 실패를 새 세션의 상태로 남기지 않는다 (아래 실패 경로도 같다)
                return False
            rt.state, rt.error = "error", f"스크립트 생성 시간 초과 ({timeout}초): {meta.name}"
            self._log(rt.error, "warn")
            return False
        except Exception as e:  # noqa: BLE001
            if self._session is not session:
                return False
            text = str(e)
            if "script(line" in text:
                m = re.search(r"script\(line (\d+)\):\s*(.*)", text)
                line = int(m.group(1)) - offset if m else 0
                rt.error = f"훅 스크립트 구문 오류 {meta.name}.js:{line if line > 0 else '?'} → {m.group(2) if m else text}"
            elif exception_name(e) == "InvalidOperationError":
                rt.state = "destroyed"
                return False
            elif app_asleep(e):
                return self._wait_for_app(rt)
            else:
                rt.error = f"스크립트 생성 실패: {diagnose(e) or text}"
            rt.state = "error"
            self._log(rt.error, "warn")
            return False
        if self._session is not session:                  # 만드는 사이 세션이 닫힘: 상태는 닫은 쪽이 정한다
            return False
        rt.handle = script
        rt.load_seq = rt.hook_seq = next(self._load_counter)      # 적용에 실패해도 훅은 남을 수 있어 먼저 정하고 끝나면 다시 정한다
        self.driver.on_message(script, self._message_handler(rt))
        self.driver.on_log(script, self._log_handler(rt))
        try:
            await asyncio.wait_for(self.driver.load(script), timeout)
        except asyncio.TimeoutError:
            if self._session is not session:
                return self._load_outdated(rt, script)
            rt.state, rt.load_hung = "error", True        # 훅을 걸었을 수 있어 여기서 바로 내리지 않고 부른 쪽이 해제 차례에 순서대로 내린다
            rt.error = (f"스크립트 로드 시간 초과 ({timeout}초): {meta.name} → 초기화 코드의 동기 대기(enumerateLoadedClasses, "
                        f"recv().wait) 확인")
            self._log(rt.error, "warn")
            return False
        except Exception as e:  # noqa: BLE001
            if self._session is not session:
                return self._load_outdated(rt, script)
            if exception_name(e) == "InvalidOperationError":
                rt.state = "destroyed"
                return False
            if app_asleep(e):                             # 앱이 깨어나 뒤늦게 훅을 걸 수 있다: 다시 적용할 때 _load_script 가 먼저 내린다
                return self._wait_for_app(rt)
            rt.state, rt.error = "error", f"스크립트 로드 실패: {diagnose(e) or str(e)}"
            self._log(f"{rt.error}: {meta.name}", "warn")
            return False
        if self._session is not session:
            return self._load_outdated(rt, script)
        if rt.state == "error":          # load 중 도착한 오류 메시지(브리지 ReferenceError 등)가 상태를 바꿨을 때
            return False
        if meta.is_bundle:
            try:
                self.driver.post(script, {"type": INIT_POST_TYPE, **init})
            except Exception as e:  # noqa: BLE001
                self._log(f"번들 init 전달 실패: {meta.name} ({type(e).__name__})", "warn")
        try:
            exports = await asyncio.wait_for(self.driver.list_exports(script), timeout)
        except Exception:  # noqa: BLE001
            exports = []
        if "init" in exports:
            try:
                await asyncio.wait_for(self.driver.rpc(script, "init", stage, init["params"]), timeout)
            except Exception as e:  # noqa: BLE001
                self._log(f"init RPC 실패: {meta.name} ({type(e).__name__}: {e})", "warn")
        if self._session is not session:
            return self._load_outdated(rt, script)
        if rt.state == "error":
            return False
        rt.state, rt.loaded_at, rt.loaded_mono = "loaded", _iso(self.clock.now()), self.clock.monotonic()
        rt.load_seq = rt.hook_seq = next(self._load_counter)      # 겹쳐 적용하면 나중에 끝난 쪽의 훅이 위에 있다
        rt.stale = False
        if meta.mode == "technique" and meta.name not in self.bypass_active:
            self.bypass_active.append(meta.name)
            self._log(f"우회 스크립트 적용: {meta.name} → 관련 항목 판정 보류 (suspend_on)", "warn")
        if meta.mode == "probe":
            self.probe_active = True
            self._probe_loaded_mono = self.clock.monotonic()
            self.signals.probe_loaded_at = _iso(self.clock.now())
            if self.signals.probe_outcome != "callbacks":   # 새 적용 = 새 시험: 유예(grace_seconds) 동안 pending
                self.signals.probe_outcome = "pending"
            self._probe_grace = self._probe_grace_for(rt)
            self._probe_token += 1
            token = self._probe_token
            self._schedule_later(self._probe_grace, lambda: self._probe_grace_elapsed(token))
        if meta.timeout and meta.mode in ("probe", "technique") and "timeout" in (self._header_keys(meta)):
            self._spawn(self._auto_unload(rt, rt.load_seq, int(meta.timeout)), loop_task=True)
        return True

    def _load_outdated(self, rt: ScriptRuntime, script: Any) -> bool:
        """적용이 끝나기 전에 세션이 닫혔거나 바뀜 → 항상 False. 로드됨으로 남기면 다음 부착이 이 스크립트를 건너뛰고, 관측이 없는 것을 '미관측'
        근거로 쓰게 된다. 새 세션에서 이미 다시 적용 중이면(핸들이 다름) 그 상태를 건드리지 않는다."""
        if rt.handle is script:
            rt.handle = None
            if rt.state in ("loading", "loaded"):
                rt.state = "unloaded"
        return False

    def _probe_grace_for(self, rt: ScriptRuntime) -> float:
        """프로브 유예 시간(초): 스펙 grace_seconds(hook.probe → ensure_loaded params) > 머리말 params > PROBE_GRACE_DEFAULT."""
        value = self._merged_params(rt).get("grace_seconds")
        try:
            seconds = float(value)
        except (TypeError, ValueError):
            return float(PROBE_GRACE_DEFAULT)
        return min(600.0, max(1.0, seconds))

    def _probe_grace_elapsed(self, token: int) -> None:
        """유예 시간이 지나도록 콜백·세션 종료가 없으면 silent (같은 적용에 대해서만)."""
        if token != self._probe_token or not self.probe_active or self.signals.probe_outcome != "pending":
            return
        self.signals.probe_outcome = "silent"
        self._publish_status()

    @staticmethod
    def _header_keys(meta: ScriptMeta) -> set[str]:
        from .scripts import extract_directives
        try:
            found, _ = extract_directives(meta.source)
        except Exception:  # noqa: BLE001
            return set()
        return {k for _, k, _v in found}

    async def _auto_unload(self, rt: ScriptRuntime, load_seq: int, seconds: int) -> None:
        """적용 1회의 자동 해제 타이머. 그사이 다시 적용했으면(load_seq 가 다름) 새 적용의 타이머에 맡긴다."""
        await self._sleep(seconds)
        if rt.state == "loaded" and rt.load_seq == load_seq and self._session is not None and not self._stopping:
            self._log(f"자동 해제 ({seconds}초 timeout): {rt.meta.name}")
            await self._unload_runtime(rt)

    def _after_loaded_all(self) -> None:
        loaded = [rt for rt in self.runtimes.values() if rt.state == "loaded"]
        attempted = [rt for rt in self.runtimes.values() if rt.state in ("loaded", "error")]
        if attempted and not loaded and not self._app_asleep:
            self.diagnostic = "로드된 스크립트 없음 → xraygun hooks lint 로 구문 확인"
            self._log(self.diagnostic, "error")
            self._publish_status()

    # ------------------------------------------------------------------ 메시지 처리 (루프 스레드, 동기)
    def _message_handler(self, rt: ScriptRuntime) -> Callable[[dict[str, Any], bytes | None], None]:
        def handler(message: dict[str, Any], data: bytes | None) -> None:
            try:
                self._handle_message(rt, message, data)
            except Exception as e:  # noqa: BLE001
                self._log_limited(f"msg-error:{rt.meta.name}",
                                  f"메시지 처리 오류 ({rt.meta.name}): {type(e).__name__}: {escape_controls(str(e), TEXT_UNSAFE_RX)[:200]}", "warn")
        return handler

    def _log_handler(self, rt: ScriptRuntime) -> Callable[[str, str], None]:
        def handler(level: str, text: str) -> None:
            try:
                self._handle_message(rt, {"type": "log", "level": level, "payload": text}, None)
            except Exception as e:  # noqa: BLE001
                self._log(f"로그 처리 오류 ({rt.meta.name}): {type(e).__name__}: {e}", "warn")
        return handler

    @staticmethod
    def _is_bulk_message(message: Any) -> bool:
        """수집 상한(초당 건수)을 적용할 메시지: evidence·log·file·legacy(스키마 없는 send)·console 로그. 브리지 요청·훅 되돌림 응답·폐기 건수·hello·
        progress·finding·verdict·스크립트 오류는 항상 처리한다 (브리지 요청을 버리면 스크립트가 recv().wait() 에서 멈춘다)."""
        if not isinstance(message, dict):
            return False
        mtype = message.get("type")
        if mtype == "log":
            return True
        if mtype != "send":
            return False
        payload = message.get("payload")
        if isinstance(payload, list):
            return not (payload[:1] == ["frida:rpc"])
        if not isinstance(payload, dict):
            return True
        if payload.get("type") in (LOAD_BRIDGE_TYPE, HOOKS_STARTED_TYPE, HOOKS_RELEASED_TYPE, DROPPED_TYPE):
            return False
        if "schema" not in payload:
            return True
        return payload.get("kind") in ("evidence", "log", "file")

    def _record_drops(self, writer: SessionWriter | None, script: str) -> None:
        """누적 폐기 수를 기록기에 넘긴다 (복원한 세션도 같은 수를 보이게)."""
        if writer is not None:
            writer.drop_update(script, self.buffers.dropped([script]), self.buffers.host_dropped([script]))

    def _note_dropped(self, script: str, n: int, host: int = 0) -> None:
        if n:
            self.buffers.note_dropped(script, n, host=host)
            self._record_drops(self.writer, script)

    @staticmethod
    def _carried_drops(message: dict[str, Any]) -> int:
        """이벤트로 저장하지 않는 메시지가 싣고 온 스크립트 측 폐기 수. 스키마 없는 send 의 dropped 는 다른 뜻일 수 있어 읽지 않는다."""
        payload = message.get("payload")
        return payload_dropped(payload) if isinstance(payload, dict) and payload.get("schema") == SCHEMA else 0

    def _handle_message(self, rt: ScriptRuntime, message: dict[str, Any], data: bytes | None) -> None:
        assert self.driver is not None
        if self._is_bulk_message(message) and not self._rate_gate.allow(rt.meta.name, self.clock.monotonic()):
            payload = message.get("payload")
            log = message.get("type") == "log" or (isinstance(payload, dict) and "schema" in payload and payload.get("kind") == "log")
            self._note_dropped(rt.meta.name, 1 + self._carried_drops(message), host=0 if log else 1)       # 로그 출력에는 찾던 호출이 없다
            self._log_once(f"flood:{rt.meta.name}", f"후킹 이벤트 유입 과다 ({rt.meta.name}: 초당 {HOOK_EVENT_RATE}건 초과) → 초과분 폐기, "
                                                    f"폐기 건수 집계", "warn")
            return
        now_ms = self.clock.now() * 1000
        parsed = parse_message(rt.meta.name, message, data, now_ms=now_ms, line_offset=rt.line_offset)
        if parsed.kind == "bridge":
            reply = self._bridges.reply_for(parsed.bridge or "")
            if rt.handle is not None:
                self.driver.post(rt.handle, reply)          # 콜백 안에서 동기 응답 (recv().wait() 해제), 비차단
            global_name = BRIDGE_GLOBALS.get(GLOBAL_TO_BRIDGE.get(parsed.bridge or "", str(parsed.bridge).lower()), str(parsed.bridge))
            if global_name not in rt.bridges_loaded:
                rt.bridges_loaded.append(global_name)
            return
        if parsed.kind == "hooking":
            rt.hook_seq = next(self._load_counter)
            return
        if parsed.kind == "released":
            waiter = self._hook_release.get(rt.meta.name)
            if waiter is not None and not waiter.done():
                count, busy = ((parsed.payload or {}).get(key) for key in ("count", "busy"))
                waiter.set_result((count if isinstance(count, int) else 0, busy if isinstance(busy, int) else 0))
            return
        if parsed.kind == "dropped":                        # 건수만 센다: 이벤트로 저장하면 링 버퍼의 증적을 밀어낸다
            self._note_dropped(rt.meta.name, payload_dropped(parsed.payload))
            return
        if parsed.kind == "ignored":
            return
        if parsed.kind == "invalid":
            self.buffers.invalid += 1
            self._note_dropped(rt.meta.name, self._carried_drops(message))
            n = self._invalid_logged.get(rt.meta.name, 0)
            if n < INVALID_LOG_LIMIT:
                self._invalid_logged[rt.meta.name] = n + 1
                self._log(f"잘못된 메시지 ({escape_controls(parsed.error or '', TEXT_UNSAFE_RX)}) → 스키마 xraygun.hook/1 확인 [{rt.meta.name}]", "warn")
            return
        event = parsed.event
        if event is None:
            return
        if parsed.kind == "legacy":
            self.buffers.legacy += 1
        if parsed.kind == "error":
            rt.errors += 1
            self._handle_script_error(rt, event)
        if parsed.kind == "hello":
            self._handle_hello(rt, event)
        if event.kind == "finding" and rt.meta.mode == "observe":
            self._log_once(f"finding-observe:{rt.meta.name}", f"관측 스크립트의 finding 메시지 무시 → mode=custom 으로 선언 ({rt.meta.name})", "warn")
            event = HookEvent(seq=0, ts=event.ts, script=event.script, kind="log", level="warn",
                              msg=f"finding 무시 (mode=observe): {event.summary}", extra={k: v for k, v in event.extra.items() if k == "dropped"})
        if event.kind == "verdict" and (rt.meta.mode != "custom" or event.item not in rt.meta.items):
            self._note_dropped(rt.meta.name, self._carried_drops(message))
            if rt.meta.mode != "custom":
                self._log_once(f"verdict-mode:{rt.meta.name}", f"verdict 메시지는 custom 스크립트만 허용 → 무시 ({rt.meta.name}, mode={rt.meta.mode})", "warn")
            else:
                self._log_once(f"verdict-item:{rt.meta.name}:{event.item}", f"verdict 대상 항목이 머리말 items 에 없음: {event.item} ({rt.meta.name})", "warn")
            return
        mask_event(event, self.markers, self.mask_mode)
        if event.kind == "evidence" and self._first_evidence_mono is None:
            self._first_evidence_mono = self.clock.monotonic()
            if self.signals.startup_terminated:         # 이전 부착의 '시작 직후 종료' 뒤 재부착에서 관측이 온다 → 지속적 대응이 아니었다
                self.signals.startup_terminated = False
                self._log("재부착 뒤 관측 수신 → 앱 시작 직후 종료 표시 해제 (일회성 종료)")
        stored, merged = self.buffers.add(event, session=self.session_id)
        rt.events += 1
        if event.extra.get("dropped"):
            self._record_drops(self.writer, rt.meta.name)
        if stored.kind == "file" and not merged:
            if self.writer is not None and parsed.data is not None and self._offload_file(stored, parsed.data):
                # 큰 텍스트 파일 증적: 텍스트 처리(mask_text)·기록을 워커 스레드로 넘긴다. jsonl 줄·WS 이벤트는 저장 경로가 정해진 뒤 작업이 남긴다 (SEC-G3)
                if self._spawn(self._store_file_async(rt, stored, parsed.data), loop_task=True) is not None:
                    return
            self._store_file(rt, stored, parsed.data)
        if self.writer is not None:
            if merged:
                self.writer.count_update(stored)
            else:
                self.writer.append(stored)
            if stored.kind == "log":
                self.writer.log_line(rt.meta.name, stored.level or "info", stored.msg or "", stored.ts)
        if stored.kind == "log" and stored.level in ("info", "warn", "error") and not merged:
            self._engine_log_rate_limited(rt.meta.name, stored)
        if stored.kind == "progress":
            rt.progress = dict(stored.extra)
            rt.cover(self.clock.monotonic())
        if stored.kind == "finding" and rt.meta.mode == "probe":
            self.signals.probe_outcome = "callbacks"
        if not merged:
            self._queue_ws_event(stored)
        if stored.kind in ("finding", "verdict") and not merged:
            self.router.on_event(stored, header_items=rt.meta.items)

    def _offload_file(self, stored: HookEvent, data: bytes) -> bool:
        return bool(stored.mime) and TEXT_MIME_RX.match(stored.mime or "") is not None and len(data) > FILE_MASK_INLINE_BYTES

    def _store_file(self, rt: ScriptRuntime, stored: HookEvent, data: bytes | None) -> None:
        """file 증적 저장 (동기, 작은 파일·이진 파일): 경로를 이벤트에 기록하고 상한 초과는 키별 제한 로그로 남긴다."""
        saved = None
        limit = int(getattr(self.config, "max_file_bytes", 5242880))
        if self.writer is not None and data is not None:
            saved = self.writer.save_file(stored, data, max_bytes=limit, markers=self.markers, mode=self.mask_mode)
        if saved is None:
            if data is not None and len(data) > limit:
                self._log_limited(f"file-cap:{rt.meta.name}", f"파일 증적 용량 상한 초과 → 저장 생략: {stored.name}", "warn")
        else:
            stored.path = saved
            self.buffers.buffer(rt.meta.name).touch()        # 스냅샷 사본에 경로 반영

    async def _store_file_async(self, rt: ScriptRuntime, stored: HookEvent, data: bytes) -> None:
        """큰 텍스트 file 증적: 워커 스레드에서 처리(mask_text)·저장하고 jsonl 줄까지 남긴 뒤 WS 이벤트를 보낸다 (루프 스레드는 막히지 않는다). 도중에
        서비스가 종료되거나 hooks restart 로 세션이 바뀌어도 파일과 이벤트 줄은 받은 세션에 함께 남는다."""
        limit = int(getattr(self.config, "max_file_bytes", 5242880))
        writer = self.writer

        def store(writer: SessionWriter) -> None:
            try:
                stored.path = writer.save_file(stored, data, max_bytes=limit, markers=self.markers, mode=self.mask_mode)
            finally:
                writer.append(stored)
                writer.flush(force=True)                # 이미 닫힌 기록기일 수 있다
        if writer is not None:
            try:
                await asyncio.to_thread(store, writer)
            except Exception as e:  # noqa: BLE001
                self._log_limited(f"file-error:{rt.meta.name}", f"파일 증적 저장 오류 ({rt.meta.name}): {type(e).__name__}: {e}", "warn")
        if stored.path is not None:
            self.buffers.buffer(rt.meta.name).touch()
        elif len(data) > limit:
            self._log_limited(f"file-cap:{rt.meta.name}", f"파일 증적 용량 상한 초과 → 저장 생략: {stored.name}", "warn")
        self._queue_ws_event(stored)

    def _handle_hello(self, rt: ScriptRuntime, event: HookEvent) -> None:
        rt.hello_seen = True
        info = event.extra
        server = str(info.get("fridaVersion") or "")
        self.runtime = str(info.get("runtime") or self.runtime or "")
        first, changed = self.frida_server is None, server != self.frida_server
        self.frida_server = server or self.frida_server
        self.signals.frida_server = self.frida_server
        bridges = info.get("bridges") if isinstance(info.get("bridges"), dict) else {}
        for name, state in bridges.items():
            if state == "loaded" and name not in rt.bridges_loaded:
                rt.bridges_loaded.append(str(name))
        host = self._host_version()
        if first:
            device_now = info.get("deviceNow")
            if isinstance(device_now, (int, float)):
                self.skew_ms = compute_skew_ms(device_now, self.clock.now() * 1000)
                self.signals.skew_ms = self.skew_ms
                if abs(self.skew_ms) > SKEW_WARN_MS:
                    self._log(f"기기·호스트 시각 차이 {abs(self.skew_ms) / 1000:.1f}초 → 귀속 창 보정 적용", "warn")
        if server and host != "?" and not self._version_checked:      # 부착마다 비교: 서버를 바꾼 뒤의 재부착, 불일치 서버에 다시 부착
            self._version_checked = True
            self.version_match = (server == host)
            policy = getattr(self.config, "version_policy", "warn")
            if not self.version_match:
                text = f"frida-server 버전 차이: 호스트 {host}, 기기 {server} → 동일 버전 권고 (minor 차이는 일부 기능 미동작 가능)"
                if policy == "strict":
                    self._log(text, "error")
                    self._spawn(self._fail_version(text))
                elif changed:                                         # 같은 서버의 재부착마다 같은 안내를 반복하지 않는다
                    self._log(text, "warn" if policy == "warn" else "info")
        self._log(f"스크립트 적용: {rt.meta.name} (Frida {server or '?'}, {self.runtime or '?'})")

    async def _fail_version(self, text: str) -> None:
        self._transition = "detach"
        try:
            await self._teardown_session(reason_log=None)
        finally:
            self._transition = None
        self._set_state(HookState.ERROR, "frida 버전 불일치", diagnostic=text, log=f"후킹 서비스 오류: {text}", level="error")

    def _handle_script_error(self, rt: ScriptRuntime, event: HookEvent) -> None:
        m = _BRIDGE_REF_RX.search(event.msg or "")
        if not m:
            return
        global_name = m.group(1)
        if not self._bridges.available:                     # 번들 자체가 없으면 lazy 재적용도 같은 오류 → 원인을 바로 표시
            rt.state = "error"
            rt.error = f"{BRIDGES_MISSING} ({rt.meta.name}: {global_name})"
            self._log(rt.error, "warn")
            return
        if rt.bridge_mode == "none" and not rt.bridge_retry_done:
            rt.bridge_retry_done = True
            self._log(f"{global_name} 브리지 미탑재 스크립트 → 로더가 브리지 자동 주입 (Frida 17 호환 모드): {rt.meta.name}", "warn")
            self._spawn(self._reload_with_lazy(rt))
            return
        rt.state = "error"
        rt.error = f"브리지 미탑재 ({rt.meta.name}) → hooks.bridges 설정 확인 (현재 {rt.bridge_mode or getattr(self.config, 'bridges', 'lazy')})"
        self._log(rt.error, "warn")

    async def _reload_with_lazy(self, rt: ScriptRuntime) -> None:
        await self._load_script(rt, rt.stage or "late", bridge_mode="lazy", reload=True)
        self._publish_status()

    def _engine_log_rate_limited(self, script: str, event: HookEvent) -> None:
        now = self.clock.monotonic()
        window = self._log_rate.setdefault(script, [])
        window[:] = [t for t in window if now - t < 1.0]
        if len(window) >= LOG_RATE_PER_SECOND:
            self._log_skipped[script] = self._log_skipped.get(script, 0) + 1
            return
        window.append(now)
        skipped = self._log_skipped.pop(script, 0)
        level = {"info": "info", "warn": "warn", "error": "error"}.get(event.level or "info", "info")
        suffix = f" 외 {skipped}건 생략" if skipped else ""
        self._log(f"[{script}] {event.msg}{suffix}", level)

    def _queue_ws_event(self, event: HookEvent) -> None:
        if len(self._event_batch) >= EVENT_BATCH_MAX:
            self._batch_dropped += 1
            return
        self._event_batch.append(event.to_dict())

    def _flush_ws_events(self) -> None:
        if not self._event_batch and not self._batch_dropped:
            return
        batch, self._event_batch = self._event_batch, []
        dropped, self._batch_dropped = self._batch_dropped, 0
        if dropped:
            batch.append({"kind": "summary", "dropped": dropped})
        self._publish({"type": "hook_events", "ts": _iso(self.clock.now()), "events": batch})

    async def _periodic_loop(self) -> None:
        """250ms: WS hook_events 배치 + 증적 flush; 10초: 부착 중 상태 발행 + 병합 count 기록. 한 번의 기록 실패가 루프를 끝내지 않는다."""
        while not self._stopping:
            await self._sleep(EVENT_BATCH_SECONDS)
            if self._stopping:
                return
            try:
                self._flush_ws_events()
                if self.writer is not None:
                    self.writer.flush()
            except Exception as e:  # noqa: BLE001 - 기록 오류는 로그로만 (SEC-G2: 루프 생존)
                self._log_limited("periodic-flush", f"증적 기록 오류: {type(e).__name__}: {e}", "warn")
            if self.state in (HookState.ATTACHED, HookState.SPAWNED) and \
                    self.clock.monotonic() - self._last_status_publish >= STATUS_PUBLISH_SECONDS:
                self._publish_status()
                self._write_session_json()       # 누적 부착 시간 갱신 (비정상 종료 뒤 복원의 부재 판정 근거)
                if self.writer is not None:
                    try:
                        self.writer.flush_counts()   # 병합 count 의 중간값 기록 (복원 시 count 유지, D5)
                    except Exception as e:  # noqa: BLE001
                        self._log_limited("periodic-flush", f"증적 기록 오류: {type(e).__name__}: {e}", "warn")

    # ------------------------------------------------------------------ 분리·크래시·재부착
    def _on_detached_factory(self, session: Any) -> Callable[[str, Any], None]:
        def handler(reason: str, crash: Any) -> None:
            if self._session is not session:
                return
            self._on_detached(str(reason), crash)
        return handler

    def _on_detached(self, reason: str, crash: Any) -> None:
        if self._stopping or self._session is None:
            return
        self._session = None
        if self._load_task is not None and not self._load_task.done() and self._load_task is not asyncio.current_task():
            self._load_task.cancel()                      # 닫힌 세션에 적용을 이어 가지 않는다 (다음 부착이 처음부터 다시 적용)
        if reason == "process-terminated":
            self._suspended = None
        else:
            self._start_release("기동 후 세션 분리")
        now_mono = self.clock.monotonic()
        if self._attached_mono is not None:
            self._live_seconds_before += int(now_mono - self._attached_mono)
        for rt in self.runtimes.values():
            rt.end_coverage(now_mono)
            if rt.state in ("loaded", "loading"):
                rt.state = "destroyed"
            rt.handle = None
        self.bypass_active = []
        crash_summary = getattr(crash, "summary", None) if crash is not None else None
        report_file = None
        if crash is not None and self.writer is not None:
            report_file = self.writer.save_crash(crash_summary, getattr(crash, "report", None), self.clock.now(), markers=self.markers,
                                                 mode=self.mask_mode)
        if reason == "process-terminated":
            if self._attached_mono is not None and (now_mono - self._attached_mono) < STARTUP_TERMINATED_SECONDS and self._first_evidence_mono is None:
                self.signals.startup_terminated = True
            by_probe = self._probe_loaded_mono is not None and (now_mono - self._probe_loaded_mono) <= self._probe_grace
            if by_probe:
                self.signals.probe_outcome = "terminated"
            if self._attached_mono is not None:
                self.terminations = [*self.terminations, {"seconds": int(now_mono - self._attached_mono), "probe": by_probe,
                                                             "crash": crash_summary}][-TERMINATIONS_MAX:]
        self._attached_mono = None
        ts = _iso(self.clock.now())
        reason_ko = DETACH_REASON_KO.get(reason, reason)
        self.detached_info = {"reason": reason, "reason_ko": reason_ko,
                              "crash": {"summary": crash_summary, "report_file": report_file} if crash is not None else None, "ts": ts}
        self.signals.last_detach = {"reason": reason, "crash_summary": crash_summary, "ts": ts}
        if reason == "application-requested":
            self._set_state(HookState.IDLE, "세션 종료", log="후킹 세션 종료 (요청)")
            self.router.session_end("hook-end")
            return
        if crash is not None or reason == "process-terminated":
            self._log(f"대상 프로세스 종료 (reason={reason}) → 런타임 보호(RASP) 또는 크래시 가능성, 증적 저장 완료 ({report_file or '크래시 보고 없음'})", "warn")
        if reason == "device-lost":
            self.device_reachable = False
            self._set_state(HookState.DETACHED, f"분리 (reason={reason})",
                            log="기기 연결 끊김 (device-lost) → USB 연결·adb/usbmuxd 상태 확인 후 자동 재부착 대기", level="warn")
        else:
            self._set_state(HookState.DETACHED, f"분리 (reason={reason})", log=f"후킹 세션 분리: reason={reason}", level="warn")
        self.router.session_end("hook-end")
        if self._effective_mode == "spawn":
            self._log(f"앱 종료 (reason={reason}) → 재기동은 xraygun hooks attach --mode spawn 또는 대시보드 부착", "warn")
            self._log("재기동 감지 시 attach 모드로 부착 (초기화 구간 미관측)")
            self._effective_mode = "attach"
        if getattr(self.config, "reconnect", True) and int(getattr(self.config, "reconnect_max", 0)) > 0:
            self._schedule_reconnect(reason=reason, count_attempt=(reason == "connection-terminated"))

    def _on_device_lost(self) -> None:
        if self._stopping:
            return
        if self._session is not None:
            self._on_detached("device-lost", None)
            return
        if self.state == HookState.WAITING:
            self._on_wait_lost("device-lost")

    def _on_process_crashed(self, crash: Any) -> None:
        if crash is None or getattr(crash, "pid", None) not in (None, self.pid):
            return
        summary = getattr(crash, "summary", None)
        path = (self.writer.save_crash(summary, getattr(crash, "report", None), self.clock.now(), markers=self.markers, mode=self.mask_mode)
                if self.writer is not None else None)
        self._log(f"대상 프로세스 크래시 보고: {summary or '-'} → 증적 {path or '저장 없음'}", "warn")
        if self.detached_info is not None and self.detached_info.get("crash") is None:
            self.detached_info["crash"] = {"summary": summary, "report_file": path}

    def _schedule_reconnect(self, *, reason: str, count_attempt: bool, poll: float | None = None) -> None:
        if self._stopping or not getattr(self.config, "reconnect", True):
            return
        if self._reconnect_task is not None and not self._reconnect_task.done():
            return
        self._reconnect_task = self._spawn(self._reconnect_loop(reason, count_attempt, poll), loop_task=True)

    async def _reconnect_loop(self, reason: str, count_attempt: bool, poll: float | None = None) -> None:
        """detached → 백오프(min(60, delay × 2^(n-1))) 뒤 재탐지. 앱 미실행이면 waiting(시도 미소모), 실행 중이면 attach 시도(1회 소모).
        기기 미검출 등 탐지 단계 실패는 reason 이 connection-terminated 였을 때만 시도를 소모한다. poll 이 주어지면(frida-server 대기)
        백오프 대신 고정 주기로 폴링하며 시도를 소모하지 않는다 (RD-03)."""
        cfg = self.config
        delay_base = float(getattr(cfg, "reconnect_delay", 5))
        attempts_max = int(getattr(cfg, "reconnect_max", 10))
        exhausted = RECONNECT_DISABLED_TEXT if attempts_max <= 0 else f"재부착 {attempts_max}회 실패 → 수동 재시작 필요 (xraygun hooks attach)"
        backoff_n = 0
        server_polls = 0
        while not self._stopping and self.state == HookState.DETACHED:
            if poll:
                delay = float(poll)
            else:
                delay = min(RECONNECT_BACKOFF_CAP, delay_base * (2 ** backoff_n))
                backoff_n += 1
            await self._sleep(delay)
            if self._stopping or self.state != HookState.DETACHED or self.driver is None:
                return
            self._transition = "attach"
            attaching = reattach = False
            try:
                dev = await self._select_device()
                pid, name = await self._resolve_pid(dev)
                if pid <= 0:
                    if getattr(cfg, "wait_for_app", True):
                        self._enter_waiting()
                        return
                    # hooks.wait_for_app: false → detached 유지, 다음 백오프에서 재탐지 (RT-04)
                    detail, _log = self._waiting_detail()
                    if self.state != HookState.DETACHED or detail != self.detail:
                        self._detach_app_not_running(log=None)
                    self._log_once("app-not-running-backoff", APP_NOT_RUNNING_BACKOFF_TEXT.format(package=self.package, cap=RECONNECT_BACKOFF_CAP))
                    continue
                # 이번 실행에서 부착한 적이 있어야 재부착이다: 기기·frida-server·앱 실행을 기다리던 초기 연결은 시도를 소모하지 않는다 (RT-03)
                reattach = bool(self._attachments)
                if reattach:
                    self._attempt += 1
                    if self._attempt > attempts_max:
                        self._set_state(HookState.ERROR, "재부착 실패", diagnostic=exhausted, log=exhausted, level="error")
                        return
                    self.reconnects += 1
                    self.signals.reconnects = self.reconnects
                    self._log(f"앱 프로세스 재탐지 → 재부착 시도 {self._attempt}/{attempts_max}")
                    self._set_state(HookState.CONNECTING, f"{name} pid {pid} 재부착")
                    self._log_once("reconnect-probe", "프로브·우회 스크립트는 재부착 시 자동 적용하지 않음 → 필요 시 수동 적용")
                else:
                    self._log(f"앱 프로세스 탐지: pid {pid} → 부착 시작")
                    self._set_state(HookState.CONNECTING, f"{name} pid {pid} (attach)")
                for rt in list(self.runtimes.values()):
                    if rt.state in ("destroyed", "unloaded", "error") and rt.meta.mode in ("observe", "custom") and not rt.manual_unloaded:
                        rt.state = "pending"
                attaching = True
                await self._attach_pid(dev, pid, name, stage="late")
                if self.state in (HookState.ATTACHED, HookState.WAITING):
                    return
            except asyncio.CancelledError:
                raise
            except HookCommandError as e:
                self._set_state(HookState.ERROR, self.detail, diagnostic=e.detail, log=f"후킹 서비스 오류: {e.detail}", level="error")
                return
            except Exception as e:  # noqa: BLE001
                name = exception_name(e)
                if name == "OperationCancelledError":
                    self._set_state(HookState.IDLE, "작업 취소", log=CANCELLED_TEXT)
                    return
                if name == "InvalidOperationError":          # 기기 객체 소실 → 다음 백오프에서 기기부터 다시 찾는다
                    self._mark_device_lost()
                    self._set_state(HookState.DETACHED, "기기 연결 끊김", diagnostic=DEVICE_LOST_TEXT,
                                    log=None if self.detail == "기기 연결 끊김" else DEVICE_LOST_TEXT, level="warn")
                    continue
                disposition = failure_disposition(e)
                text = diagnose(e, device_id=self._device_label(), host_version=self._host_version(), package=self.package,
                                attach_timeout=getattr(cfg, "attach_timeout", 20), attempt=self._attempt, attempts_max=attempts_max,
                                reason=reason, phase=getattr(e, "xraygun_phase", None))
                if disposition == "error":
                    self._set_state(HookState.ERROR, self.detail, diagnostic=text, log=f"후킹 서비스 오류: {text}", level="error")
                    return
                if disposition == "server-wait":          # frida-server 미응답: 느린 폴링으로 전환, 시도 미소모, 로그는 드물게
                    server_polls += 1
                    poll = poll or SERVER_WAIT_POLL_SECONDS
                    self.detached_info = {"reason": exception_name(e), "reason_ko": text, "crash": None, "ts": _iso(self.clock.now())}
                    quiet = server_polls % SERVER_WAIT_LOG_EVERY != 1
                    wait_text = self._server_wait_text()
                    self._set_state(HookState.DETACHED, text, diagnostic=f"{text}, {wait_text}",
                                    log=None if quiet else f"{text}, {wait_text}", level="warn")
                    continue
                if attaching or count_attempt or connection_lost(e):   # attach() 자체의 실패는 항상 시도를 소모한다
                    self._attempt += not reattach         # 재부착은 요청하기 전에 이미 셌다
                    if self._attempt > attempts_max:
                        self._set_state(HookState.ERROR, "재부착 실패", diagnostic=exhausted, log=exhausted, level="error")
                        return
                self._set_state(HookState.DETACHED, text, log=text, level="warn")
            finally:
                self._transition = None

    # ------------------------------------------------------------------ 분리·재시작·해제
    async def _teardown_session(self, *, reason_log: str | None) -> None:
        """로드된 스크립트 unload(InvalidOperationError 무시) → session.detach(). eternalize 는 호출하지 않는다."""
        session, self._session = self._session, None
        for task in (self._wait_task, self._load_task):
            if task is not None and not task.done() and task is not asyncio.current_task():
                task.cancel()
        await self._release_suspended("기동 후 세션 종료")
        if session is not None and self.driver is not None:
            # 적용의 역순으로 해제: 같은 Java 메서드를 후킹한 스크립트를 먼저 적용한 것부터 내리면 나중 스크립트의 훅이 해제된 메모리를 가리켜
            # 앱이 종료된다 (실기기 확인). 오류 상태로 남은 스크립트의 훅도 같은 순서로 내린다
            ordered = sorted(self.runtimes.values(), key=lambda r: r.load_seq, reverse=True)
            await self._release_java_hooks(ordered)
            clock = asyncio.get_running_loop().time
            until = clock() + STOP_UNLOAD_BUDGET
            answers = True                               # 응답이 한 번 끊긴 앱(화면이 꺼져 동결된 앱 등)에는 나머지 해제를 요청만 한다
            for rt in self.runtimes.values():
                rt.end_coverage(self.clock.monotonic())
            for rt in ordered:
                if rt.state != "destroyed" and rt.handle is not None:
                    try:
                        limit = max(0.05, until - clock()) if self._stopping else UNLOAD_TIMEOUT if answers else 0.05
                        await asyncio.wait_for(self.driver.unload(rt.handle), limit)
                    except asyncio.TimeoutError:
                        answers = False
                    except Exception:  # noqa: BLE001 - InvalidOperationError(이미 소멸) 포함
                        pass
                if rt.state in ("loaded", "loading"):    # loading: 적용 작업이 취소됨 → 다음 부착에서 다시 적용
                    rt.state = "unloaded"
                rt.handle = None
            try:
                await asyncio.wait_for(self.driver.detach(session), UNLOAD_TIMEOUT)
            except Exception:  # noqa: BLE001
                pass
            if self._attached_mono is not None:
                self._live_seconds_before += int(self.clock.monotonic() - self._attached_mono)
            self._attached_mono = None
        self.bypass_active = []
        self.probe_active = False
        if reason_log:
            self._log(reason_log)

    async def _detach_requested(self) -> None:
        self._transition = "detach"
        try:
            for task in (self._wait_task, self._reconnect_task):
                if task is not None and not task.done():
                    task.cancel()
            had_session = self._session is not None
            await self._teardown_session(reason_log="후킹 세션 종료 (요청)")
            if self._leftover():                           # 재접속을 멈추므로 재개하지 못한 앱은 지금 재개를 요청한다 (실패하면 _leftover_loop)
                await asyncio.shield(self._keep(self._release_leftover()))
            self._set_state(HookState.IDLE, "분리됨 (요청)")
            if had_session:
                self.router.session_end("hook-end")
        finally:
            self._transition = None
        if self.writer is not None:
            self.writer.flush(force=True)

    async def _restart(self, mode: str) -> None:
        self._transition = "restart"
        old = self.session_id
        try:
            for task in (self._wait_task, self._reconnect_task, self._run_last_task):
                if task is not None and not task.done() and task is not asyncio.current_task():
                    task.cancel()
            if self._session is not None:
                self.router.session_end("hook-end")
            await self._teardown_session(reason_log=None)
            if self.writer is not None:
                self.writer.close()
            self.buffers.clear()
            for rt in list(self.runtimes.values()):
                rt.state, rt.events, rt.errors, rt.progress, rt.bridges_loaded, rt.handle = "pending", 0, 0, None, [], None
                rt.manual_unloaded = False
                rt.covered_mono, rt.observed_s = None, 0
            self.restored_from, self.restored_events = None, 0
            self._merged_sessions = set()
            self._rate_gate.reset()
            self._restore_done = True
            self.signals = SessionSignals(api_level=self.signals.api_level, os_version=self.signals.os_version)
            self._live_seconds_before = 0
            self.terminations = []
            self._attempt = 0
            self.reconnects = 0
            self.skew_ms, self.frida_server, self.version_match = None, None, None
            self._attachments, self._timeline = [], []
            self._invalid_logged, self._log_skipped, self._log_rate = {}, {}, {}
            self.session_id, self.writer, self.restarted = None, None, True
            placeholder = session_id_for(0, self.clock.now())
            self._log(f"후킹 세션 재시작: 새 세션 {placeholder.rsplit('-', 1)[0]}-<pid> (이전 관측 버퍼 초기화, 증적은 hooks/{old or '-'}/ 에 보존)")
        finally:
            self._transition = None
        await self._attach(mode, new_session=True)

    def _last_loaded_observe(self) -> ScriptRuntime | None:
        loaded = [rt for rt in self.runtimes.values() if rt.state == "loaded"]
        return max(loaded, key=lambda r: r.load_seq) if loaded else None

    def _check_unload_allowed(self, rt: ScriptRuntime) -> None:
        if rt.meta.mode != "observe":
            return
        last = self._last_loaded_observe()
        if last is not None and last is not rt:
            raise HookCommandError(409, UNLOAD_REFUSED)

    def _lookup_builtin(self, name: str) -> ScriptRuntime | None:
        """hooks.builtin 필터(auto/none/목록) 때문에 카탈로그에 없는 내장 스크립트를 운영자 요청 시점에 등록한다 (probe·load 명령)."""
        timeout = int(getattr(self.config, "script_timeout", 30))
        issues: dict[str, list[LintIssue]] = {}
        for meta in builtin_catalog(script_timeout=timeout, cache=self._scan_cache, issues_out=issues):
            if meta.name == name and meta.applies_to(self.platform):
                self.catalogue = {**self.catalogue, meta.name: meta}
                self._issues_by_path[meta.path] = list(issues.get(meta.path, []))
                return self._add_runtime(ScriptRuntime(meta=meta, issues=list(issues.get(meta.path, []))))
        return None

    def _builtin_platforms(self, bare: str) -> list[str]:
        """전체 내장 카탈로그에서 이름(또는 플랫폼 접미사 보완)이 일치하는 스크립트의 플랫폼 목록 (다른 플랫폼 전용 여부 안내용, U20)."""
        timeout = int(getattr(self.config, "script_timeout", 30))
        names = {bare, f"{bare}_android", f"{bare}_ios"}
        for meta in builtin_catalog(script_timeout=timeout, cache=self._scan_cache):
            if meta.name in names:
                return list(meta.platforms)
        return []

    def _find_runtime(self, name: str) -> ScriptRuntime:
        rt = self.runtimes.get(name)
        if rt is None:
            try:
                meta = resolve_ref(name, self.project_dir, catalogue=self.catalogue.values(), platform=self.platform)
            except KeyError:
                bare = name[len("builtin:"):] if name.startswith("builtin:") else name
                found = self._lookup_builtin(bare) or (self._lookup_builtin(f"{bare}_{self.platform}") if not bare.endswith(f"_{self.platform}") else None)
                if found is None:
                    other = self._builtin_platforms(bare)
                    if other and self.platform not in other:
                        raise HookCommandError(409, f"플랫폼 불일치: {name} ({', '.join(other)} 전용, 대상 {self.platform})") from None
                    raise HookCommandError(404, f"알 수 없는 스크립트: {name}") from None
                return found
            rt = self.runtimes.get(meta.name)
            if rt is None:
                rt = self._add_runtime(ScriptRuntime(meta=meta))
        return rt

    async def _load_command(self, name: str, params: dict[str, Any] | None) -> dict[str, Any]:
        rt = self._find_runtime(name)
        if self._session is None or self.state not in (HookState.ATTACHED, HookState.SPAWNED):
            raise HookCommandError(409, "후킹 세션 미부착 → 부착 후 재요청")
        if rt.meta.disabled or rt.meta.name in set(getattr(self.config, "disabled", None) or []):
            raise HookCommandError(409, f"비활성 스크립트: {rt.meta.name} (hooks.disabled 또는 파일 비활성)")
        if not rt.meta.applies_to(self.platform):
            raise HookCommandError(409, f"대상 플랫폼용 스크립트 아님: {rt.meta.name} ({', '.join(rt.meta.platforms)})")
        issues = rt.issues or []
        if any(i.level == "error" for i in issues):
            raise HookCommandError(422, "훅 스크립트 검증 실패", [i.to_dict() for i in issues])
        if params:
            rt.params = dict(params)
        rt.manual_unloaded = False                      # 명시적 적용 → 자동 재적용 허용으로 복귀
        if rt.state == "loading":
            raise HookCommandError(409, f"로드 진행 중인 스크립트: {rt.meta.name} → 완료 후 재요청")
        if rt.state == "loaded":
            self._check_unload_allowed(rt)
            self._log(f"스크립트 재적용: {rt.meta.name} (관측 버퍼 유지)")
        await self._load_script(rt, "late", reload=rt.state == "loaded")
        self._publish_status()
        return rt.to_dict()

    def _uses_java_hooks(self, rt: ScriptRuntime) -> bool:
        return rt.meta.is_bundle or "Java" in rt.bridges_loaded or \
            (rt.bridge_mode == "prepend" and "java" in bridge_names_for(rt.meta.bridges, self.platform))

    async def _release_java_hooks(self, targets: Iterable[ScriptRuntime]) -> None:
        """해제할 스크립트의 Java 훅을 실제로 걸린 순서의 역순으로 먼저 되돌리고, 훅 안에 있던 앱 스레드가 빠져나올 시간을 준다. 앱이 훅을 실행하는
        중에 바로 해제하면 해제된 대체 메서드로 복귀해 앱이 종료된다 (실기기 확인). 응답이 없으면 상한까지만 기다린다."""
        assert self.driver is not None
        if self.platform != "android" or not self._bridges.releases_java_hooks:
            return
        waiters: dict[str, asyncio.Future[tuple[int, int]]] = {}              # 이름 → (되돌린 훅 수, 앱 스레드가 아직 실행 중인 훅 수)
        for rt in sorted(targets, key=lambda r: r.hook_seq, reverse=True):
            if rt.handle is None or rt.state == "destroyed" or rt.meta.is_bundle or not self._uses_java_hooks(rt):
                continue                                  # 번들(ESM)은 자체 브리지를 쓰므로 요청을 받지 못한다
            waiters[rt.meta.name] = self._hook_release[rt.meta.name] = asyncio.get_running_loop().create_future()
            try:
                self.driver.post(rt.handle, {"type": RELEASE_HOOKS_TYPE})
            except Exception:  # noqa: BLE001 - InvalidOperationError(이미 소멸) 포함
                waiters.pop(rt.meta.name).cancel()
        try:
            if waiters:
                done, _ = await asyncio.wait(waiters.values(), timeout=HOOK_RELEASE_TIMEOUT)
                if any(w.result()[0] for w in done):
                    await asyncio.sleep(HOOK_RELEASE_GRACE)
                busy = {name: w.result()[1] for name, w in waiters.items() if w in done and w.result()[1]}
                if busy:
                    self._log(f"실행 중인 훅 {sum(busy.values())}개 ({', '.join(busy)}) → 해제하면 앱이 종료될 수 있음, 종료 시 앱 재실행", "warn")
        finally:
            for name, waiter in waiters.items():
                waiter.cancel()
                if self._hook_release.get(name) is waiter:
                    del self._hook_release[name]

    async def _release_handle(self, rt: ScriptRuntime, state: str) -> None:
        """인스턴스 해제. 상태는 기다리기 전에 정하고, 세션이 닫혀 이미 정리된 스크립트는 건드리지 않는다 (상태는 닫은 쪽이 정한다)."""
        assert self.driver is not None
        if rt.handle is None:
            return
        rt.end_coverage(self.clock.monotonic())
        handle, rt.handle, rt.state = rt.handle, None, state
        try:
            await asyncio.wait_for(self.driver.unload(handle), UNLOAD_TIMEOUT)
        except Exception:  # noqa: BLE001
            pass

    async def _unload_runtime(self, rt: ScriptRuntime) -> None:
        """스크립트 1개 해제 (진행 중인 적용·해제가 끝난 뒤)."""
        session = self._session
        async with self._script_gate.unloading():
            if session is not None and self._session is session and rt.handle is not None:
                await self._take_down(rt, "unloaded")

    def _taken_down_with(self, rt: ScriptRuntime) -> list[ScriptRuntime]:
        """rt 를 내릴 때 함께 내릴 스크립트(rt 포함)를 내리는 순서(적용의 역순)로 돌려준다. rt 보다 나중에 훅이 걸렸거나 나중에 적용한 Java 훅 스크립트가 대상이다.
        두 순서가 다르면(spawn 의 첫 스크립트는 훅이 맨 나중에 걸린다) 새로 든 스크립트에도 같은 조건을 적용한다."""
        group = [rt]
        if self.platform == "android" and self._uses_java_hooks(rt):
            rest = [r for r in self.runtimes.values() if r is not rt and r.handle is not None and r.state != "destroyed" and self._uses_java_hooks(r)]
            while True:
                loaded, hooked = min(r.load_seq for r in group), min(r.hook_seq for r in group)
                more = [r for r in rest if r.load_seq > loaded or r.hook_seq > hooked]
                if not more:
                    break
                group += more
                rest = [r for r in rest if not any(r is m for m in more)]
        return sorted(group, key=lambda r: r.load_seq, reverse=True)

    async def _take_down(self, rt: ScriptRuntime, state: str) -> None:
        """(_script_gate 의 해제 차례에) 스크립트 1개를 내리고 state(unloaded, 곧 다시 적용하면 loading, 적용 시간 초과면 error)로 둔다. Android 에서 Java 훅을 쓰는 스크립트가 뒤에
        적용되어 있으면 그 스크립트들을 역순으로 내린 뒤 다시 적용한다: 같은 메서드를 후킹한 앞 스크립트만 내리면 뒤 스크립트의 훅이 끊기고 이후
        해제에서 앱이 종료된다 (실기기 확인). 프로브는 다시 적용하면 새 시험이 되고 오류 상태 스크립트는 다시 실패하므로 내리기만 한다.
        기다리는 사이 세션이 바뀌면 그대로 끝낸다: 남은 스크립트와 표시는 새 세션의 것이다."""
        session = self._session
        group = self._taken_down_with(rt)
        await self._release_java_hooks(group)
        if self._session is not session:                  # 되돌림을 기다리는 사이 세션이 닫힘
            return
        again: list[ScriptRuntime] = []
        for other in group:
            if other is rt:
                await self._release_handle(rt, state)
                if self._session is not session:
                    return
                continue
            # 다시 적용할 때까지 loading: 점검 요청이 끼어들어 따로 적용하지 않는다. 그 밖에는 error, 또는 다른 요청이 재적용을 기다리는 중(loading)
            probe, reapply = other.meta.mode == "probe", other.state == "loaded"
            await self._release_handle(other, "unloaded" if probe else "loading" if reapply else other.state)
            if self._session is not session:
                return
            if probe:
                self.probe_active = False
                self._log(f"스크립트 해제: {other.meta.name} (공유 훅 보호) → 필요 시 xraygun hooks load {other.meta.name} 로 재적용")
            elif reapply:
                again.insert(0, other)
            else:
                self._drop_bypass(other)
        if rt.meta.mode == "probe":
            self.probe_active = False
        if state == "unloaded":
            self._drop_bypass(rt)
            self._log(f"스크립트 해제: {rt.meta.name}")
        if again:
            self._log(f"공유 훅 유지: {rt.meta.name} 뒤에 적용한 스크립트 {len(again)}개 재적용 (관측 버퍼 유지)")
        for other in again:
            if self._session is not session or self._stopping:
                return
            await self._apply_script(other, "late")
            if self._session is session and other.load_hung and other.handle is not None:
                await self._take_down(other, "error")

    async def _unload_command(self, name: str) -> dict[str, Any]:
        rt = self._find_runtime(name)
        if rt.state != "loaded" and not (rt.state == "error" and rt.handle is not None):      # 오류 상태라도 훅은 걸려 있을 수 있다
            raise HookCommandError(409, f"적용 상태가 아닌 스크립트: {rt.meta.name} ({SCRIPT_STATE_KO.get(rt.state, rt.state)})")
        self._check_unload_allowed(rt)
        rt.manual_unloaded = True                       # ensure_loaded·재부착이 되살리지 않는다 (hooks load / restart 로 해제)
        await self._unload_runtime(rt)
        self._publish_status()
        return rt.to_dict()

    async def _probe_command(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        name = f"hook_detection_probe_{self.platform}"
        rt = self.runtimes.get(name) or self._lookup_builtin(name)
        if rt is None:
            raise HookCommandError(404, f"알 수 없는 스크립트: {name}")
        if self._session is None or self.state not in (HookState.ATTACHED, HookState.SPAWNED):
            raise HookCommandError(409, "후킹 세션 미부착 → 부착 후 재요청")
        if params:
            rt.params = dict(params)
        rt.manual_unloaded = False
        if rt.state in ("loaded", "loading"):
            return self.status()
        await self._load_script(rt, "late")
        self._publish_status()
        return self.status()

    def _post_command(self, name: str, message: dict[str, Any]) -> dict[str, Any]:
        assert self.driver is not None
        rt = self._find_runtime(name)
        if rt.state != "loaded" or rt.handle is None:
            raise HookCommandError(409, f"적용 상태가 아닌 스크립트: {rt.meta.name} ({SCRIPT_STATE_KO.get(rt.state, rt.state)})")
        self.driver.post(rt.handle, dict(message))
        return {"ok": True}

    # ------------------------------------------------------------------ 복원·가져오기
    def _restore_candidates(self) -> list[dict[str, Any]]:
        """복원 후보 (최신순): 같은 패키지, 기기 id 를 알면 같은 기기, restore_hours 이내, 현재 세션 제외."""
        hours = int(getattr(self.config, "restore_hours", 24))
        if hours <= 0 or not self.evidence_dir:
            return []
        now = self.clock.now()
        device_id = self.device_info.get("id") if self.device_info else getattr(self.target, "device", None)
        out: list[dict[str, Any]] = []
        for info in list_sessions(self.evidence_dir):
            if info.get("_id") == self.session_id or not is_session_id(str(info.get("_id"))):
                continue
            if info.get("package") != self.package:
                continue
            dev = info.get("device") if isinstance(info.get("device"), dict) else {}
            if device_id and dev.get("id") and dev.get("id") != device_id:
                continue
            age = session_age_hours(info, now)
            if age is None or age > hours:
                continue
            out.append(info)
        return out

    @staticmethod
    def _session_chain(info: dict[str, Any]) -> set[str]:
        """세션이 이미 병합한 세션들 (session.json 의 restored_from·merged_sessions)."""
        chain = {str(s) for s in (info.get("merged_sessions") or []) if is_session_id(str(s))}
        if is_session_id(str(info.get("restored_from") or "")):
            chain.add(str(info["restored_from"]))
        return chain

    async def _restore_at_start(self) -> None:
        """서비스 시작 시 복원 (§4.7, B25): 같은 대상의 restore_hours 이내 최신 세션을 버퍼에 재생한다. 앱 미실행(waiting)·기기 부재여도
        restored_from 이 먼저 정해져 hook.* 행이 이전 판정 근거를 유지한다. 세션 id 는 부착 시 기록되고 그때 새 세션 jsonl 로 이월된다."""
        if self._restore_done:
            return
        self._restore_done = True
        for info in self._restore_candidates()[:RESTORE_TRIES]:      # 관측이 없는 최신 세션(즉시 분리 등)은 건너뛰고 그다음 세션
            result = await asyncio.to_thread(replay_session, info["_dir"], self.buffers, new_session=self.session_id, markers=self.markers,
                                             mode=self.mask_mode)
            if result["events"] <= 0:
                continue
            old = str(info["_id"])
            self.restored_from = old
            self.restored_events = int(result["events"])
            self.signals.restored_seconds = int(info.get("attached_seconds") or 0)
            self._merged_sessions = {old} | self._session_chain(info)
            self._count_replayed(result)
            age = session_age_hours(info, self.clock.now()) or 0.0
            self._log(f"후킹 관측 복원: 세션 {old}, 이벤트 {self.restored_events}건 ({age:.1f}시간 전) → "
                      f"새 세션 {self.session_id or '(부착 시 생성)'} 에 병합")
            self._notify_reachable()
            self._publish_status()
            return

    def _count_replayed(self, result: dict[str, Any]) -> None:
        runtimes = self.runtimes
        for script, n in (result.get("per_script") or {}).items():
            rt = runtimes.get(script)
            if rt is not None:
                rt.events += int(n)

    def _carry_into_session(self, before_seq: int, merged_seqs: list[int]) -> None:
        """가져온 이벤트를 현재 세션으로 이월 (새 이벤트와 그 파일 증적 + count 만 늘어난 기존 이벤트의 evidence_count 줄). 재생 중에 도착한
        실시간 이벤트와, 재생 중에 앱이 시작되어 첫 부착이 기록한 이벤트는 이미 기록되어 있다."""
        writer = self.writer
        if writer is None:
            return
        merged, added = set(merged_seqs), []
        for ev in self.buffers.stored():
            if ev.session is None and self.session_id:
                ev.session = self.session_id
            replayed = ev.restored or "restored_count" in ev.extra       # 재생 직후 같은 실시간 관측이 병합되면 restored 표시가 지워진다
            if replayed and ev.seq > before_seq and ev.seq not in self._carried:
                added.append(ev)
            elif ev.seq in merged:
                writer.count_line(ev)
        self._carry_events(writer, added)

    async def _import_command(self, session: str) -> dict[str, Any]:
        """hooks import SESSION_ID / POST /api/hooks/import: 지정 세션의 관측을 현재 버퍼에 병합.

        세션 id 형식(hk-…)과 evidence_dir/hooks/ 아래 디렉터리만 허용 (404). 이미 병합된 세션(자동 복원·이전 가져오기·그 세션들이
        병합했던 세션)과 현재 세션은 409 → 같은 관측·관측 시간이 두 번 더해지지 않는다. 패키지가 없거나 다르면 409.
        """
        sid = str(session or "").strip()
        directory = session_dir(self.evidence_dir, sid)
        if directory is None or not directory.is_dir():
            raise HookCommandError(404, f"복원할 후킹 세션 없음: {sid or '-'}")
        info = read_session_info(directory)
        if info is None:
            raise HookCommandError(404, f"복원할 후킹 세션 없음: {sid}")
        if sid == self.session_id or sid in self._merged_sessions:
            raise HookCommandError(409, f"이미 병합된 후킹 세션: {sid}")
        package = str(info.get("package") or "")
        if package != self.package:
            raise HookCommandError(409, f"패키지 불일치: {package or '-'} ≠ {self.package}")
        chain = self._session_chain(info)
        overlap = sorted(chain & (self._merged_sessions | ({self.session_id} if self.session_id else set())))
        if overlap:
            raise HookCommandError(409, f"이미 병합된 후킹 세션 포함: {', '.join(overlap)} → 겹치지 않는 세션만 병합 가능")
        before = self.buffers.last_seq
        result = await asyncio.to_thread(replay_session, str(directory), self.buffers, new_session=self.session_id, markers=self.markers,
                                         mode=self.mask_mode)
        self._merged_sessions |= {sid} | chain
        if self.restored_from is None:
            self.restored_from = sid
        self.restored_events += int(result["events"])
        self.signals.restored_seconds += int(info.get("attached_seconds") or 0)
        self._count_replayed(result)
        self._carry_into_session(before, list(result.get("merged_seqs") or []))
        self._log(f"후킹 관측 병합: 세션 {sid}, 이벤트 {result['events']}건 → 현재 세션 {self.session_id or '(부착 시 생성)'}")
        self._write_session_json()
        self._notify_reachable()
        self._publish_status()
        return self.status()

    def _write_session_json(self) -> None:
        """session.json: attached_seconds 는 누적값(이 세션의 부착 시간 + 복원·병합한 세션들의 누적 부착 시간) → 다음 복원의 부재 판정 근거."""
        if self.writer is None or self.session_id is None:
            return
        self.writer.write_session_json({
            "package": self.package, "device": dict(self.device_info) if self.device_info else {}, "platform": self.platform,
            "started": _iso(self._attached_wall) if self._attached_wall else _iso(self.clock.now()),
            "attached_seconds": self.attached_seconds(), "live_seconds": self._attached_seconds_live(),
            "restored_seconds": int(self.signals.restored_seconds or 0), "skew_ms": self.skew_ms, "restored_from": self.restored_from,
            "merged_sessions": sorted(self._merged_sessions), "attachments": list(self._attachments), "timeline": list(self._timeline[-50:]),
            "mode": self._effective_mode, "frida": {"host": self._host_version(), "server": self.frida_server},
        })


__all__ = ["HookState", "STATE_KO", "SCRIPT_STATE_KO", "DETACH_REASON_KO", "COMMAND_ACTIONS", "WAIT_POLL_SECONDS", "PROBE_GRACE_DEFAULT",
           "SERVER_WAIT_POLL_SECONDS", "SERVER_WAIT_TEXT", "SERVER_WAIT_MANUAL_TEXT", "PACKAGE_MISSING_TEXT", "PID_GONE_TEXT",
           "PROCESS_MISSING_TEXT", "APP_NOT_RUNNING_BACKOFF_TEXT", "RECONNECT_DISABLED_TEXT", "SPAWN_SELECTOR_TEXT", "FILE_MASK_INLINE_BYTES",
           "HookCommandError", "BuiltinExcludedError", "JailedDeviceError", "HookService", "ScriptRuntime", "diagnose", "failure_disposition"]
