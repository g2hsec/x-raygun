"""점검 엔진: 항목 상태 저장, 이벤트 버스, 자동 점검 실행/스케줄링, 기기 연결 감시, 입력 변경 감시, 점검 환경·아티팩트 기록.

실행 모델 요약
- 항목 단위 실행(run_item): 항목의 스펙을 순서대로 실행하고 결과를 병합·집계한다. 플러그인은 워커 스레드에서 실행되며
  동시 실행 수는 max_parallel(세마포어)로 제한한다. 항목 상태 `running` 은 첫 플러그인이 실제로 시작된 뒤에 설정되고,
  슬롯을 기다리는 항목은 페이로드의 `queued` 로 구분한다.
- 플러그인별 시간 상한(CheckSpec.timeout): 초과 시 error 결과로 대체하고 슬롯을 해제한다. 스레드는 강제 종료되지 않으므로
  ctx.cancel_event 로 협조 중단을 요청하고 경고 로그를 남긴다.
- 스케줄러: 1초 틱마다 주기(interval) 스펙 중 만기된 것만 실행한다. 플러그인의 platforms 가 대상 플랫폼을 포함하지 않는
  스펙은 예약하지 않는다. 미점검 초기화(pending) 항목은 다음 틱에 전체 스펙을 다시 실행한다.
- 기기 감시: engine.device_poll 초마다 backend.available() 을 스레드에서 호출해 연결 상태를 추적한다. 연결 해제 중에는
  기기 플러그인(adb.*, ios 동적)을 보류하고 항목 비고에 "기기 미연결 대기" 를 표시하며, 재연결 시 보류한 스펙을 다시 실행한다.
- 입력 감시: engine.watch_inputs 가 켜져 있으면 target 의 manifest/apk/ipa/source_dir/app_dir 변경을 감지해(watchfiles 또는
  mtime 폴링) 3초 디바운스 후 정적 스펙을 다시 실행한다.
- 영속화: state.json 에 항목 상태와 플러그인 누적 상태(plugin_state, JSON 직렬화 가능 값만)를 저장하고 복원한다.
- 결과의 유효 범위: 결과 행마다 basis(판정 규칙 버전, 플랫폼, 패키지, 빌드)를 저장한다. 현재 값과 다른 행은 stale 문구를 붙이고, 그 행을 다시
  실행할 때까지 pass 를 양호의 근거로 쓰지 않는다. 시작 시(load_state), 아티팩트 해시 계산 후, 실행 중 입력 파일 교체 후에 다시 판단한다(_reassess).
- 대기 결과: 이번 서버 실행에서 판정할 관측을 아직 얻지 못했다는 결과(data.waiting, 트래픽 수집 대기·후킹 미부착·후킹 서비스 오류·부착 뒤 관련 호출
  미관측)는 이전 서버 실행에서 얻은 같은 앱·판정 기준의 결과를 지우지 않는다(_keep_earlier). 이전 행을 '이전 실행 결과' 로 표시해 남기고 kept 에 대기 사유를 적는다. 표시된
  행이므로 pass 는 양호의 근거로 쓰지 않는다.
- 서비스(hooks=, traffic=): Frida 후킹 서비스와 프록시 트래픽 서비스는 Engine 생성 시 주입되는 선택 객체다. start() 가 서비스별
  run(bridge) 작업을 띄우고 stop() 이 stop() 을 8초 상한으로 기다린 뒤 작업을 취소한다. 서비스는 EngineBridge 를 통해 로그·이벤트
  발행·항목 재점검(trigger_checks)·후킹 도달성 변경(hooks_reachable_changed)을 요청한다. hook.* 스펙은 기기 백엔드가 끊겨도
  후킹 서비스가 도달 가능(reachable)하면 실행한다(_deferred_now). snapshot() 의 hooks/traffic 키는 서비스 status() 전체,
  engine_info()(GET /api/device 의 engine, snapshot 의 engine) 의 hooks/traffic 키는 §6.6 요약(_hooks_summary/_traffic_summary)이다.
- 저장소 화면(stores=): 앱이 저장한 값을 표로 읽는 선택 객체다 (stores.service.StoreService). dumps 처럼 스스로 작업을 띄우므로 연결(bind)과 종료(stop),
  전체 점검 뒤의 읽기 한 번(_read_stores)만 맡는다. 항목 판정에는 영향을 주지 않는다.
- 항목 페이로드의 제목·위험·대표 값·노출 수·보이는 곳(findings.payload)은 결과 행이 바뀔 때만 다시 계산한다(_finding). 근거 표 전체와 설명은 항목 하나를 열
  때만 만든다(item_detail).
- 수동 점검표: 체크리스트에 manual_list 로 표시한 항목은 취약이나 오류가 아닌 동안 결과(lane result)가 아니라 점검표(lane manual)에 있다. 점검은 계속 실행하며
  상태는 그대로이고, 점검이 찾은 의심 근거의 수(finding_count)를 단서로 보인다. summary() 의 counts 는 전체 항목, results 와 manual_list 는 그 둘로 나눈 수이다.
- 수동 지정 증적(pin_evidence): 점검자가 플로우·후킹 이벤트를 항목에 연결한 목록은 ItemState.pinned 에 보관되며 자동 집계·초기화가
  건드리지 않는다.
"""
from __future__ import annotations

import asyncio
import functools
import hashlib
import inspect
import json
import sys
import time
import traceback
from collections import deque
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Iterable
from urllib.parse import quote

from . import builds, findings, knowledge, known, savefile
from .checklist import Checklist
from .checks import CheckContext, get_check, make_adb, make_ios
from .checks.base import REGISTRY, RULES_VERSION, STALE_KEY, SUPPORT_KEY, is_device_check, is_proof, is_support_only, skipped
from .dump.store import DUMP_DIR
from .savefile import StateFileError
from .standards import referenced_standards
from .models import (DEFAULT_CHECK_TIMEOUT, PINNED_KINDS, PINNED_LIMIT, RESULT_SKIP, STATUS_KO, CheckItem, CheckResult,
                     CheckSpec, ItemState, Status, Target, now_iso)

_ORDER = {"fail": 0, "review": 1, "error": 2, "pass": 3}
_LEVEL_BY_STATUS = {"fail": "fail", "review": "warn", "error": "error", "pass": "ok", "pending": "info",
                    "running": "info", "na": "info"}
VERDICT_LOG_LIMIT = 160      # 항목 판정 로그에 싣는 요약 길이 상한
LOCKED_LOG_LIMIT = 120       # 수동 판정 유지 안내에 병기하는 자동 결과 요약 길이 상한
ELLIPSIS = "…"          # … : 로그 요약이 잘렸음을 표시
SUPPORT_MARK = " (보조 근거)"                  # 보조 근거 pass 행의 비고·증적 표시 (checks.base.supported)
SUPPORT_NOTE = "보조 근거만 확보 → 양호 판정 근거 부족, 미확인 범위 수동 확인"
STALE_NOTE = "이전 결과만 확보 → 현재 앱·판정 기준의 양호 근거 부족, 재점검 필요"
STALE_SESSION_NOTE = " (후킹·트래픽 관측은 새 세션에서 다시 수집)"
MARK_NOTE = "점검한 뒤에 새로 한 민감 표시 미반영 → 양호 판정 근거 부족, 재점검 필요"
KEPT_NOTE = "이전 실행 결과만 확보 → 양호 판정 근거 부족, 이번 실행의 관측으로 재점검 필요"
CONFLICT_NOTE = "점검 입력의 빌드 불일치({}) → 현재 앱의 양호 근거 부족, 같은 빌드로 맞춘 뒤 재점검"
# 결과 행의 basis 가 현재와 다른 사유. 행에는 '<사유> 결과' 또는 이전 세션의 관측을 다시 읽은 행이면 '<사유> 관측' 으로 표시한다
OTHER_PLATFORM, OTHER_PACKAGE, OTHER_BUILD = "다른 플랫폼", "다른 앱", "이전 빌드"
OTHER_RULES, UNKNOWN_BUILD = "이전 판정 기준", "빌드 미확인"
OTHER_INPUT, OTHER_INSTALL = "입력 빌드 불일치", "기기 앱 빌드 불일치"
BEFORE_MARK = "민감 표시 전"                   # 점검한 뒤에 점검자가 새로 표시한 값이나 이름이 있음
BEFORE_UNMARK = "민감 표시 해제 전"            # 점검한 뒤에 지운 표시가 근거에 들어 있을 수 있음
NOT_KEPT = (OTHER_PLATFORM, OTHER_PACKAGE, OTHER_BUILD, OTHER_RULES)     # 대기 결과(data.waiting)가 그대로 대신하는 이전 행
EARLIER_RUN = "이전 실행"                      # 대기 결과 대신 남긴 행. 앱과 판정 기준은 현재와 같다
KEPT_KEY = "kept"                             # 남긴 행에 적는 대기 사유 (이번 실행의 대기 결과 요약)
SESSION_BASIS_LIMIT = 200                     # 상태 파일에 남기는 관측 세션별 basis 상한 (최근 순)
SESSION_KEYS = ("session", "session_id", "restored_from")   # flow.*·hook.* 결과의 data 에서 관측 세션 id 를 담는 키
DEVICE_WAIT_NOTE = "기기 미연결 대기"           # 연결 해제 중 기기 플러그인을 보류한 항목의 비고 표시
INPUT_DEBOUNCE = 3.0                          # 입력 변경 감지 후 정적 점검 재실행까지의 디바운스(초)
INPUT_POLL_INTERVAL = 15.0                    # watchfiles 미설치 시 mtime 폴링 주기(초)
DEVICE_READY_TIMEOUT = 15.0                   # 시작 시 첫 기기 상태 확인을 기다리는 상한(초)
SAVE_RETRIES = 3                              # 상태 파일 저장 재시도 횟수 (Windows 파일 잠금 등 OSError)
SAVE_RETRY_DELAY = 0.2                        # 재시도 간격(초)
HISTORY_LIMIT = 50
ENVIRONMENT_CHECKS = {"android": "adb.device_info", "ios": "ios.device_info"}   # 시작 시 1회 실행하는 점검 환경 수집 플러그인
ENVIRONMENT_ITEM_ID = "__environment__"
ARTIFACT_FILE = "artifact.json"               # xraygun pull 이 evidence_dir 에 남기는 산출물 정보
SERVICE_STOP_TIMEOUT = 8.0                    # stop() 이 서비스(후킹·트래픽) stop() 을 기다리는 상한(초)
LEARN_INTERVAL = 30.0                         # 통신·후킹 기록에서 아는 값을 모으는 주기(초)
VALUE_PLACES = 5                              # 아는 값마다 GET /api/values 에 싣는 점검의 수
# 아는 값의 목록이 바뀌면 다시 판정하는 점검: 저장소, 로그, 통신
VALUE_CHECKS = {"adb.prefs_plaintext", "adb.sqlite_scan", "adb.file_permissions", "adb.logcat_sensitive", "ios.storage_scan", "ios.syslog_sensitive", "flow.sensitive"}
MARK_CHECKS = {name for name in VALUE_CHECKS if not name.startswith("flow.")}          # 저장된 자리를 보는 점검
SERVICE_LABELS = {"hooks": "후킹", "traffic": "트래픽"}          # 서비스 키 → 로그 표기
SERVICE_LOG_CATEGORY = {"hooks": "hook", "traffic": "flow"}    # 서비스 키 → 로그 category (대시보드 필터 hook/flow)
PIN_LABEL_LIMIT = 160                         # 수동 지정 증적 라벨 길이 상한
AUTOBIND_SPEC = {"name": "hook.observe", "interval": 30, "timeout": 30}   # 자동 연결 시 추가하는 hook.observe 스펙 설정
_SESSION_SUMMARY_KEYS = ("id", "name", "started", "auto", "ca_trust")   # engine_info()["traffic"]["active_session"] 에 남기는 필드


def _count(value: Any) -> int:
    """요약 수치 변환: 정수로 해석되지 않거나 음수이면 0."""
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _hooks_summary(status: dict[str, Any] | None) -> dict[str, Any] | None:
    """후킹 서비스 status() → GET /api/device 의 engine.hooks 요약 (§6.6 {state, state_ko, pid, scripts, events} + device_reachable).

    scripts 는 로드된 스크립트 수, events 는 스크립트별 관측 수의 합이다. 스크립트 머리말(params 기본값 등)·카탈로그 목록·설정 값은
    싣지 않는다: 전체 상태는 GET /api/hooks 와 snapshot()["hooks"] 가 제공한다.
    """
    if not isinstance(status, dict):
        return None
    scripts = status.get("scripts")
    rows = [s for s in scripts if isinstance(s, dict)] if isinstance(scripts, list) else []
    return {"enabled": bool(status.get("enabled", True)), "state": status.get("state"), "state_ko": status.get("state_ko"),
            "pid": status.get("pid"), "scripts": sum(1 for s in rows if s.get("state") == "loaded"),
            "events": sum(_count(s.get("events")) for s in rows), "device_reachable": bool(status.get("device_reachable"))}


def _traffic_summary(status: dict[str, Any] | None) -> dict[str, Any] | None:
    """트래픽 서비스 status() → GET /api/device 의 engine.traffic 요약 (§6.6 {flows, sessions, active_session, tls_failed, cleartext}).

    active_session 은 세션 식별 필드(id, name, started, auto, ca_trust)만 남긴다. 1차 도메인 목록·마스킹 방식 등 설정 값은 싣지 않는다:
    전체 통계는 GET /api/flows/stats 와 snapshot()["traffic"] 이 제공한다.
    """
    if not isinstance(status, dict):
        return None
    active = status.get("active_session")
    session = {k: active.get(k) for k in _SESSION_SUMMARY_KEYS} if isinstance(active, dict) else None
    sessions = status.get("sessions")
    return {"enabled": bool(status.get("enabled", True)), "flows": _count(status.get("flows")),
            "sessions": len(sessions) if isinstance(sessions, list) else _count(sessions), "active_session": session,
            "tls_failed": _count(status.get("tls_failed")), "cleartext": _count(status.get("cleartext"))}


def _verdict_changed(prev: dict[str, Any] | None, res: CheckResult) -> bool:
    """실행한 스펙의 결과가 이전 결과와 판정상 다른지: 상태·요약을 비교한다 (실행 시각 ts 와 증적 줄의 차이는 변화로 보지 않음).
    이전 결과가 없거나 다른 앱·판정 기준의 것이었으면 변화다."""
    return (not isinstance(prev, dict) or prev.get("status") != res.status or prev.get("summary") != res.summary
            or bool(prev.get(STALE_KEY)))


def _clip(text: str, limit: int) -> str:
    """로그용 요약 절단: limit 자를 넘는 텍스트만 (limit-1)자에서 자르고 끝에 … 를 붙여 잘렸음을 표시한다 (결과 길이 limit 이내).

    대시보드·TUI 로그 패널은 메시지를 그대로 보여주므로, 표시 없이 자르면 판정 문구가 중간에 끊긴 것처럼 보인다.
    """
    text = str(text)
    if len(text) <= limit:
        return text
    return text[: max(limit - 1, 0)] + ELLIPSIS


def _json_default(obj: Any) -> str:
    """상태 파일 직렬화 시 JSON 으로 표현할 수 없는 값(플러그인 data 의 객체 등)은 문자열로 기록한다."""
    return str(obj)


def _field(obj: Any, key: str, default: Any = None) -> Any:
    """매핑 또는 객체(데이터클래스·SimpleNamespace)의 필드를 같은 방식으로 읽는다 (서비스 반환값은 덕 타이핑으로 다룬다)."""
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def describe_flow(flow: Any) -> str:
    """플로우(사전 또는 Flow 객체)의 한 줄 라벨: 'GET https://host/path → 200' / 'tls_failed host:443 → 오류 문구'."""
    request = _field(flow, "request")
    response = _field(flow, "response")
    server = _field(flow, "server") or {}
    error = _field(flow, "error")
    if request:
        method = _field(request, "method") or "-"
        scheme = _field(request, "scheme") or ""
        host = _field(request, "host") or _field(server, "host") or "-"
        path = _field(request, "path") or "/"
        text = f"{method} {scheme}://{host}{path}" if scheme else f"{method} {host}{path}"
        status = _field(response, "status") if response else None
        if status is not None:
            text += f" → {status}"
        elif error:
            text += f" → {_field(error, 'msg') or '오류'}"
        return text
    kind = _field(flow, "kind") or "flow"
    host = _field(server, "host") or _field(_field(flow, "client") or {}, "sni") or "-"
    port = _field(server, "port")
    text = f"{kind} {host}" + (f":{port}" if port else "")
    if error:
        text += f" → {_field(error, 'msg') or '오류'}"
    return text


def describe_hook_event(event: Any) -> str:
    """후킹 이벤트(사전 또는 HookEvent)의 한 줄 라벨: '[script] api(args) → ret' / '[script] 판정 요약'."""
    script = _field(event, "script") or "-"
    kind = _field(event, "kind") or "evidence"
    if kind in ("finding", "verdict"):
        item = _field(event, "item")
        status = _field(event, "status") or ""
        head = f"[{script}] {kind}" + (f" {item}" if item else "") + (f" {status}" if status else "")
        return f"{head}: {_field(event, 'summary') or ''}".rstrip(": ")
    if kind == "log":
        return f"[{script}] {_field(event, 'level') or 'info'}: {_field(event, 'msg') or ''}"
    if kind == "file":
        return f"[{script}] 파일 {_field(event, 'name') or '-'} ({_field(event, 'mime') or '-'})"
    if kind == "progress":
        return f"[{script}] 진행 {_field(event, 'phase') or '-'}"
    args = _field(event, "args") or []
    text = f"[{script}] {_field(event, 'api') or kind}({', '.join(str(a) for a in args)})"
    ret = _field(event, "ret")
    if ret not in (None, ""):
        text += f" → {ret}"
    count = _field(event, "count")
    if isinstance(count, int) and count > 1:
        text += f" ×{count}"
    return text


def build_identity(target: Target, artifact: dict[str, Any] | None) -> dict[str, str]:
    """점검 대상 빌드의 식별 정보 {sha256, version}. 해시를 계산할 수 없으면(apk·ipa 미지정, .app 디렉터리) 디코딩된 매니페스트·Info.plist 의
    버전만 남고, 둘 다 없으면 빈 사전이다."""
    info = artifact or (builds.declared_version(target) if target.platform == "android" else {})
    out = {"sha256": str(info["sha256"])} if info.get("sha256") else {}
    version = builds.label(info)
    if version:
        out["version"] = version
    return out


def _changed_key(a: dict[str, str], b: dict[str, str]) -> str | None:
    """두 빌드가 다르다는 것을 보여 주는 키. 해시가 같아도 버전이 다르면 매니페스트·소스가 다른 빌드의 것이다. 다른 값이 없으면 None."""
    if a.get("sha256") and b.get("sha256") and a["sha256"] != b["sha256"]:
        return "sha256"
    return "version" if a.get("version") and b.get("version") and builds.versions_differ(a["version"], b["version"]) else None


def _same_build(a: dict[str, str], b: dict[str, str]) -> bool | None:
    """같은 빌드인지. 비교할 값이 없으면 None (양쪽 모두 식별 정보가 없으면 교체를 알 수 없으므로 True)."""
    if _changed_key(a, b):
        return False
    return True if not (a or b) or any(a.get(k) and b.get(k) for k in ("sha256", "version")) else None


def _texts(value: Any, *keys: str) -> bool:
    """값이 모두 문자열이고 keys 가 모두 있는 사전인지 (상태 파일에서 읽은 값의 형식 확인)."""
    return isinstance(value, dict) and set(keys) <= value.keys() and all(isinstance(value[k], str) for k in keys or value)


def _valid_basis(basis: Any) -> bool:
    """상태 파일에서 읽은 basis 의 형식 확인. 손상된 값은 이전 형식의 행처럼 다룬다."""
    return isinstance(basis, dict) and _texts(basis.get("build")) and _texts(basis.get("inputs") or {"reason": "", "detail": ""}, "reason", "detail") \
        and _texts(basis.get("device") or {"version": ""}, "version")


def _other_install(basis: dict[str, Any]) -> bool:
    """점검 대상과 다른 빌드가 설치된 기기에서 얻은 결과인지 (_difference 가 남긴 conflict. 버전을 읽지 못한 경우는 제외)."""
    return bool(basis.get("conflict") and (basis.get("device") or {}).get("version"))


def _other_app(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """두 basis 가 서로 다른 앱(플랫폼·패키지·빌드)의 것임이 확실한지 (판정 규칙 버전은 보지 않음)."""
    return any(a.get(k) and b.get(k) and a[k] != b[k] for k in ("platform", "package")) or _same_build(a["build"], b["build"]) is False


def _row_sessions(row: dict[str, Any]) -> list[str]:
    """후킹·트래픽 결과 행이 근거로 쓴 관측 세션 id."""
    data = row.get("data") or {}
    return [data[k] for k in SESSION_KEYS if data.get(k) and isinstance(data[k], str)]


def _carried_sessions(row: dict[str, Any]) -> list[str]:
    """트래픽 결과 행이 근거로 쓴 이전 서버 실행의 캡처 세션 id (flow.* 의 data.carried)."""
    carried = (row.get("data") or {}).get("carried")
    return [s for s in carried if isinstance(s, str)] if isinstance(carried, list) else []


def _basis_sessions(row: dict[str, Any], origin: str | None) -> list[str]:
    """행의 basis 가 나타내는 세션. 플로우는 세션별로 저장되므로 함께 본 이전 세션(origin)의 basis 는 그 세션에만 해당하고, 후킹은 이어받은 관측이
    새 세션에 섞이므로 행의 세션 전체에 해당한다."""
    return [origin] if origin in _carried_sessions(row) else _row_sessions(row)


def _row_mark(row: dict[str, Any]) -> str:
    """결과 행의 비고·증적 표시: ' (보조 근거)', ' (이전 빌드 결과)'. 해당 없으면 빈 문자열."""
    return (SUPPORT_MARK if is_support_only(row) else "") + (f" ({row[STALE_KEY]})" if row.get(STALE_KEY) else "")


def _json_copy(value: Any) -> Any:
    """JSON 직렬화 가능한 값의 독립 복사본. 직렬화 불가(객체·집합 등)이면 ValueError/TypeError."""
    return json.loads(json.dumps(value, ensure_ascii=False))


def _load_watchfiles() -> Any:
    """watchfiles 모듈(uvicorn[standard] 의존성). 없으면 None 을 돌려주어 mtime 폴링으로 대체한다."""
    try:
        import watchfiles
    except ImportError:
        return None
    return watchfiles


def _task_not_started(task: asyncio.Task) -> bool:
    """루프가 아직 첫 단계를 실행하지 않은 작업인지 (코루틴 상태 CORO_CREATED). 판별할 수 없으면 False (기존 대기 경로 유지)."""
    try:
        coro = task.get_coro()
        return inspect.iscoroutine(coro) and inspect.getcoroutinestate(coro) == inspect.CORO_CREATED
    except Exception:  # noqa: BLE001 - 작업 구현이 달라도 종료 경로는 계속
        return False


def resolve_evidence_path(evidence_dir: str | None, rel: str) -> Path | None:
    """GET /evidence/<rel> 로 제공할 파일 경로. evidence_dir 아래의 실제 파일만 허용한다.

    상대 경로를 정규화하고 `..`·절대 경로·드라이브 문자·심볼릭 링크로 evidence_dir 밖을 가리키는 요청은 None (서버는 404).
    `xraygun dump` 의 저장 위치(dump/)도 None.
    NUL 바이트가 든 경로도 None 이다 (Path.resolve()/is_file() 의 ValueError "embedded null character" 를 500 으로 흘리지 않음).
    """
    if not evidence_dir or not rel:
        return None
    text = str(rel).replace("\\", "/")
    if text.startswith("/") or "\x00" in text or "\x00" in str(evidence_dir):
        return None
    parts = [p for p in text.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts) or ":" in parts[0]:
        return None
    try:
        base = Path(evidence_dir).resolve()
        full = base.joinpath(*parts).resolve()
        if full != base and base not in full.parents:
            return None
        if full != base and full.relative_to(base).parts[0].lower() == DUMP_DIR:
            return None                     # 앱 파일·메모리 원본: 인증 없는 대시보드로 제공하지 않음
        if not full.is_file():
            return None
    except (OSError, ValueError):
        return None
    return full


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_artifact_json(evidence_dir: str | None) -> dict[str, Any] | None:
    if not evidence_dir:
        return None
    p = Path(evidence_dir) / ARTIFACT_FILE
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def compute_artifact(target: Target) -> dict[str, Any] | None:
    """점검 대상 산출물 정보: 경로·sha256·크기·수정 시각·버전.

    버전은 비용이 낮은 입력(디코딩된 매니페스트, 그것과 다르면 APK 자신의 매니페스트, IPA/.app 의 Info.plist)에서 읽고, 없으면
    `xraygun pull` 이 남긴 <evidence_dir>/artifact.json 을 참조한다(해시 또는 경로가 일치할 때만; 불일치는 notes 에 기록). apk/ipa 가 없고
    artifact.json 만 있으면 그 내용을 쓰되, 매니페스트의 버전과 다르면 이전 빌드의 기록이므로 해시를 쓰지 않는다. 산출물 정보가 전혀 없으면 None.
    """
    platform = target.platform
    stored = _load_artifact_json(target.evidence_dir)
    path = target.apk if platform == "android" else target.ipa
    kind = "apk" if platform == "android" else "ipa"
    if not path and platform == "ios" and target.app_dir:
        path, kind = target.app_dir, "app_dir"
    if not path and stored and stored.get("path"):
        path = str(stored["path"])
    if not path:
        return None
    p = Path(path)
    art: dict[str, Any] = {"path": str(p), "name": p.name, "kind": kind, "exists": p.exists(), "sha256": None, "size": None,
                           "mtime": None, "version": None, "version_code": None, "version_source": None,
                           "package": target.package or None, "collected_at": now_iso(), "notes": []}
    if p.is_file():
        try:
            st = p.stat()
            art["size"] = st.st_size
            art["mtime"] = datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds")
            art["sha256"] = file_sha256(p)
        except OSError as e:
            art["notes"].append(f"파일 읽기 실패 ({e})")
    elif p.is_dir():
        art["kind"] = "app_dir"
        try:
            art["mtime"] = datetime.fromtimestamp(p.stat().st_mtime).astimezone().isoformat(timespec="seconds")
        except OSError:
            pass
    else:
        art["notes"].append("파일 없음 → target 경로 확인")
    if platform == "android":
        art.update(builds.declared_version(target))
        own = builds.apk_version(p) if target.apk else {}
        if own and (not builds.label(art) or builds.versions_differ(builds.label(own), builds.label(art))):
            art.update({"version": None, "version_code": None, **own}, version_source="apk")
        old = {"version": (stored or {}).get("version_name") or (stored or {}).get("version"), "version_code": (stored or {}).get("version_code")}
        if not target.apk and builds.label(art) and builds.label(old) and builds.versions_differ(builds.label(old), builds.label(art)):
            art.update(sha256=None, size=None, mtime=None)
            art["notes"].append(f"{ARTIFACT_FILE} 의 버전 {builds.label(old)} 이 매니페스트의 버전 {builds.label(art)} 과 불일치 → 이전 추출 기록 제외, "
                                "xraygun pull 재실행 또는 target.apk 지정")
            stored = None
    else:
        art.update(builds.plist_version(p))
    if stored:
        stored_sha = stored.get("sha256")
        if stored_sha and art["sha256"]:
            same = stored_sha == art["sha256"]                     # 해시가 있으면 해시로만 동일성 판단
        else:
            same = str(stored.get("path") or "") == str(p)
        if same:
            if not art["version"]:
                stored_version = stored.get("version_name") or stored.get("version")
                if stored_version:
                    art["version"] = str(stored_version)
                    art["version_source"] = ARTIFACT_FILE
            if art["version_code"] is None and stored.get("version_code") is not None:
                art["version_code"] = stored.get("version_code")
            for key in ("min_sdk", "target_sdk", "debuggable", "signer", "splits", "collected_at"):
                if stored.get(key) is not None:
                    art[f"pull_{key}" if key == "collected_at" else key] = stored.get(key)
            if art["sha256"] is None and stored.get("sha256"):
                art["sha256"] = stored.get("sha256")
                art["notes"].append(f"sha256 는 {ARTIFACT_FILE} 기록값 (파일 재해시 불가)")
        else:
            art["notes"].append(f"{ARTIFACT_FILE} 의 sha256·경로가 현재 산출물과 불일치 → xraygun pull 재실행 시 갱신")
    return art


class EngineBridge:
    """후킹·트래픽 서비스가 엔진에 접근하는 창구. 서비스는 xraygun.engine 을 import 하지 않고 run(bridge) 로 이 객체만 받는다.

    - 동기 메서드는 이벤트 루프 스레드에서 호출하는 것을 전제로 한다. trigger_checks·hooks_reachable_changed 는 다른 스레드에서
      불려도 루프로 넘긴다(엔진이 call_soon_threadsafe 로 처리).
    - items 는 엔진의 항목 사전(id → CheckItem) 그대로이며 읽기 전용으로 다룬다. states 는 읽기 전용 매핑 뷰다.
    - hook_specs()/flow_specs() 는 항목별 hook.* / flow.* 스펙 목록(라우팅·트리거 표 작성용), active_bypass()/ca_trust()/
      hook_session_id()/hook_skew_ms() 는 상대 서비스의 status()/active_session() 에서 읽는다 (서비스가 없으면 기본값).
    """

    def __init__(self, engine: "Engine") -> None:
        self._engine = engine

    @property
    def loop(self) -> asyncio.AbstractEventLoop | None:
        return self._engine._loop

    @property
    def target(self) -> Target:
        return self._engine.target

    @property
    def evidence_dir(self) -> str | None:
        return self._engine.target.evidence_dir

    @property
    def state_path(self) -> Path | None:
        return self._engine.state_path

    @property
    def platform(self) -> str:
        return self._engine.target.platform

    @property
    def items(self) -> dict[str, CheckItem]:
        return self._engine.items

    @property
    def states(self) -> MappingProxyType:
        return MappingProxyType(self._engine.states)

    @property
    def device_connected(self) -> bool:
        return self._engine.device_connected

    async def log(self, msg: str, level: str = "info", item_id: str | None = None, category: str | None = None) -> None:
        await self._engine.log(msg, level, item_id, category=category)

    async def publish(self, event: dict[str, Any]) -> None:
        """WS 구독자에게 이벤트 발행 (type·ts 는 서비스가 채우고 seq 는 엔진이 붙인다)."""
        await self._engine._publish(event)

    def trigger_checks(self, item_id: str, names: Iterable[str], by: str = "hook") -> None:
        self._engine.trigger_checks(item_id, set(names), by)

    def hooks_reachable_changed(self, reachable: bool) -> None:
        self._engine.hooks_reachable_changed(reachable)

    def is_locked(self, item_id: str) -> bool:
        st = self._engine.states.get(item_id)
        return bool(st is not None and st.locked)

    def item_status(self, item_id: str) -> str:
        """항목 상태 값(pending/running/pass/fail/review/na/error). 알 수 없는 항목은 빈 문자열."""
        st = self._engine.states.get(item_id)
        return st.status.value if st is not None else ""

    def run_in_thread(self, fn: Any, *args: Any) -> Any:
        """워커 스레드에서 fn(*args) 실행 (await 가능한 코루틴 반환)."""
        return asyncio.to_thread(fn, *args)

    def hook_specs(self) -> dict[str, list[CheckSpec]]:
        return self._engine._specs_by_prefix("hook.")

    def flow_specs(self) -> dict[str, list[CheckSpec]]:
        return self._engine._specs_by_prefix("flow.")

    def active_bypass(self) -> list[str]:
        status = self._engine._service_status("hooks") or {}
        return [str(n) for n in (_field(status, "bypass_active") or [])]

    def ca_trust(self) -> str:
        """활성 캡처 세션의 CA 신뢰 상태 (system|user|none|unknown). 트래픽 서비스가 없거나 세션이 없으면 unknown."""
        svc = self._engine.traffic
        getter = getattr(svc, "active_session", None) if svc is not None else None
        if not callable(getter):
            return "unknown"
        try:
            session = getter()
        except Exception:  # noqa: BLE001 - 서비스 내부 오류는 기본값으로
            return "unknown"
        return str(_field(session, "ca_trust") or "unknown")

    def other_build_session(self, session_id: str) -> bool:
        """관측 세션이 점검 대상과 다른 앱·빌드의 것임이 확실한지 (기록이 없거나 비교할 값이 없으면 False)."""
        basis = self._engine._sessions.get(session_id)
        return basis is not None and self._engine._difference(basis)[0] in (OTHER_PLATFORM, OTHER_PACKAGE, OTHER_BUILD)

    def hook_session_id(self) -> str | None:
        status = self._engine._service_status("hooks")
        value = _field(status, "session_id") if status else None
        return str(value) if value else None

    def hook_skew_ms(self) -> int | None:
        status = self._engine._service_status("hooks")
        value = _field(status, "skew_ms") if status else None
        return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


class Engine:
    def __init__(self, checklist: Checklist, target: Target, *, project_name: str = "",
                 state_path: str | Path | None = None, run_on_start: bool = True, adb: Any = None,
                 ios: Any = None, max_parallel: int = 4, device_poll: float = 5, watch_inputs: bool = True,
                 hooks: Any = None, traffic: Any = None, dumps: Any = None, stores: Any = None, watch_stores: bool = False, values: Any = None,
                 warnings: list[str] | None = None):
        self.checklist = checklist
        self.items: dict[str, CheckItem] = checklist.by_id()
        self.target = target
        self.project_name = project_name or checklist.name
        self.state_path = Path(state_path) if state_path else None
        self.run_on_start = run_on_start
        if not target.evidence_dir:
            target.evidence_dir = str((self.state_path.parent / "evidence") if self.state_path
                                      else Path(".xraygun") / "evidence")
        # 시뮬레이션 기기(device: demo)는 증적 디렉터리의 flows/demo_device.json 에 연결: CLI 의 proxy set·ca install 결과를 점검(adb.proxy_settings 등)이
        # 그대로 본다 (E2E-10). 실기기 Adb 는 evidence_dir 을 쓰지 않는다. 증적 디렉터리를 먼저 정한 뒤 만든다.
        self.adb = adb if adb is not None else (make_adb(target.device, evidence_dir=target.evidence_dir)
                                                if target.platform == "android" else None)
        self.ios = ios if ios is not None else (make_ios(target.device) if target.platform == "ios" else None)
        self._standards = referenced_standards(self.items.values())
        self._found: dict[str, tuple[Status, list[dict[str, Any]], dict[str, Any]]] = {}     # 항목 → (상태, 결과 행, 근거 요약) (_finding)
        self.states: dict[str, ItemState] = {iid: ItemState() for iid in self.items}
        self.logs: deque[dict[str, Any]] = deque(maxlen=500)
        self.max_parallel = max(1, int(max_parallel))
        self.device_poll = max(0, device_poll or 0)                # 초. 0 이면 기기 감시 비활성 (정수 설정값은 정수 유지)
        self.watch_inputs = bool(watch_inputs)
        self.input_debounce = INPUT_DEBOUNCE
        self.watch_poll_interval = INPUT_POLL_INTERVAL
        self.device_ready_timeout = DEVICE_READY_TIMEOUT
        self._ctx_state: dict[tuple[str, str], dict[str, Any]] = {}
        self._subs: set[asyncio.Queue] = set()
        self._running: set[str] = set()         # run_item 진행 중인 항목 (슬롯 대기 포함)
        self._before: dict[str, tuple[Status, bool]] = {}  # 진행 중인 항목의 실행 전 (상태, 잠금). 실행 중 초기화하면 (미점검, 해제)
        self._active: set[str] = set()          # 플러그인 스레드가 실제로 실행 중인 항목
        self._shown_running: set[str] = set()   # 이번 실행에서 점검중으로 이미 알린 항목
        self._active_ctx: dict[str, CheckContext] = {}
        self._next_run: dict[tuple[str, str], float] = {}
        self._rerun: set[str] = set()           # 다음 스케줄러 틱에 전체 스펙을 다시 실행할 항목 (미점검 초기화)
        self._deferred: dict[str, set[str]] = {}   # 기기 미연결로 보류한 스펙 (재연결 시 실행)
        self._device_waiting: set[str] = set()     # 비고에 기기 미연결 대기를 표시한 항목
        self._tasks: set[asyncio.Task] = set()
        self._sem: asyncio.Semaphore | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._started = False
        self._stopping = False
        self.stop_errors: list[str] = []                # 종료 중의 오류 로그: 대시보드·TUI 가 이미 닫히므로 serve/start 가 표준 오류로 알린다
        self._seq = 0                                   # 이벤트·스냅샷 일련번호 (오래된 이벤트 식별용)
        self._startup_notes: list[tuple[str, str]] = []  # read_state·load_state 경고 (start 시 로그로 송출)
        self._state_read = False                        # read_state 를 마치고 아직 적용(load_state)하지 않았는지
        self._saved: tuple[dict[str, Any], dict[str, ItemState], set[str]] | None = None   # 읽은 상태 파일의 (내용, 항목 상태, 복원하지 못한 항목)
        self._other_items: dict[str, Any] = {}          # 상태 파일의 항목 가운데 현재 체크리스트에 없는 것 (다른 체크리스트로 시작해도 판정이 지워지지 않게 그대로 다시 쓴다)
        self._state_error = ""                          # 시작을 중단한 사유. 있으면 상태 파일에 쓰지 않는다
        self._save_failing = ""                         # 이미 알린 저장 실패의 종류. 저장에 성공하면 비운다
        # 기기 연결 상태. 시뮬레이션 백엔드는 항상 연결 상태이며, 실기기는 첫 확인(device_poll) 전까지 "확인 전" 으로 둔다
        self._device: dict[str, Any] = {"connected": True, "detail": "확인 전", "since": now_iso()}
        self._device_known = False
        if str(target.device or "") == "demo":
            self._device["detail"] = self.backend_description()
            self._device_known = True
        self._device_ready: asyncio.Event | None = None
        self._environment: dict[str, Any] | None = None
        self._env_task: asyncio.Task | None = None
        self._artifact: dict[str, Any] | None = None
        self._saved_artifact: dict[str, Any] | None = None
        self._artifact_lock = asyncio.Lock()             # 시작 시 해시 계산과 입력 변경 후 재계산이 겹치지 않게 한다
        # 현재 빌드. 시작 직후에는 아직 모르므로 결과 행의 basis 가 이 사전을 공유하고, 처음 계산한 값은 같은 사전에 채운다. 이후 바뀌면 새 사전을 쓴다
        self._build: dict[str, str] = {}
        self._build_known = False                        # 빌드 식별 정보를 계산했는지 (계산 결과가 빈 사전이어도 True)
        self._inputs: dict[str, Any] = {}                # 정적 점검 입력들의 빌드 비교 결과 {reason, detail}. 빌드와 같은 방식으로 행의 basis 가 공유한다
        self._owners: dict[str, dict[str, Any]] = {}     # 입력(source, device) → 그 상태를 처음 본 때의 빌드 (_owner)
        self._sessions: dict[str, dict[str, Any]] = {}   # 관측 세션 id → 그 세션을 처음 판정에 쓴 때의 basis
        self._restored = False                           # 상태 파일에서 자동 점검 결과를 복원했는지
        self._judged: set[tuple[str, str]] = set()       # 이번 실행의 결과를 저장한 (항목, 점검): 이전 실행의 결과가 더 남아 있지 않다 (_keep_earlier)
        self._watch_mode = "off"
        self._watch_stop: asyncio.Event | None = None
        self._pending_inputs: list[str] = []
        self._last_input_change = 0.0
        self._debounce_task: asyncio.Task | None = None
        # 선택 서비스: Frida 후킹(hooks.HookService / DemoFrida), 프록시 트래픽(flows.FlowService / DemoTraffic). 없으면 None
        self.hooks = hooks
        self.traffic = traffic
        self._bridge = EngineBridge(self)
        self.dumps = dumps                                   # 덤프 실행기 (dump.service.DumpService). 없으면 None
        if dumps is not None:
            dumps.bind(self._bridge, self.adb)
        self.stores = stores                                 # 저장소 화면 (stores.service.StoreService). 없으면 None
        self.watch_stores = bool(watch_stores)               # 시작할 때 저장소 변경 확인을 켤지
        self._full_runs = 0                                  # 진행 중인 전체 점검의 수
        if stores is not None:
            stores.bind(self._bridge, self.adb)
        # 이미 아는 값(known.Keeper): 등록한 시험 값과 통신에서 본 값. start 가 판정에 쓰는 목록을 채우고 stop 이 비운다
        self.values = values if values is not None else known.Keeper(self.state_path.with_name(known.VALUES_FILE) if self.state_path else None,
                                                                     getattr(getattr(traffic, "config", None), "pii_markers", None), known.sensitive_names(target))
        if isinstance(getattr(hooks, "markers", None), list):
            self.values.mirrors.append(hooks.markers)
        self._values_due = False                             # 지난번에 배운 뒤로 새 통신이나 후킹 기록이 있는지
        self._values_places: tuple[Any, dict[str, dict[str, Any]]] | None = None          # 근거에서 찾은 자리 (_value_places)
        self.service_stop_timeout = SERVICE_STOP_TIMEOUT
        self._pending_triggers: dict[str, set[str]] = {}     # 실행 중 항목에 들어온 trigger_checks 요청 (완료 후 재실행)
        self._pending_trigger_by: dict[str, str] = {}        # 위 요청의 by 값 (마지막 요청 기준)
        self._status_warned: set[str] = set()                # status() 호출 오류를 1회만 기록한 서비스 키
        self._service_tasks: dict[str, asyncio.Task] = {}    # 서비스 run(bridge) 작업 (stop() 뒤 정상 종료를 잠시 기다린다)
        self._autobind_unknown_logged: set[tuple[str, str]] = set()   # 자동 연결에서 1회만 경고한 (알 수 없는 항목 ID, 스크립트)
        self._config_warnings: list[str] = [str(w) for w in (warnings or []) if str(w).strip()]   # 설정 로더의 시작 경고

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._sem = asyncio.Semaphore(self.max_parallel)
        self._device_ready = asyncio.Event()
        self.load_state()
        if problem := self.values.fill():
            self._startup_notes.append((problem, "warn"))
        self._reassess("values")                             # 서버가 꺼진 동안 새로 한 민감 표시
        self._apply_platform_na()
        self._started = True
        await self.log(f"엔진 시작: {self.checklist.name} ({len(self.items)}개 항목) / 대상 "
                       f"{self.target.platform} {self.target.package or '-'} / 백엔드 {self.backend_description()}")
        for msg, level in self._startup_notes:
            await self.log(msg, level)
        self._startup_notes.clear()
        for msg in self._config_warnings:
            await self.log(msg, "warn")
        self._autobind_hooks()
        self._seed_schedule()
        self._spawn(self._scheduler_loop())
        self._spawn(self._artifact_task())
        backend = self._backend()
        if backend is not None and self.device_poll > 0 and callable(getattr(backend, "available", None)):
            self._spawn(self._device_monitor_loop())
        else:
            detail = ("기기 감시 비활성 (engine.device_poll: 0)" if backend is not None
                      else "기기 백엔드 없음 (정적 점검만 수행)")
            self._device = {"connected": True, "detail": detail, "since": now_iso()}
            self._device_known = True
            self._device_ready.set()
            if backend is not None:
                self._spawn_environment()
        for key, svc in self._services():
            if getattr(svc, "enabled", True) is False or not callable(getattr(svc, "run", None)):
                continue
            await self.log(f"{SERVICE_LABELS[key]} 서비스 시작: {getattr(svc, 'description', None) or '-'}", "info",
                           category=SERVICE_LOG_CATEGORY[key])
            self._service_tasks[key] = self._spawn(self._service_task(key, svc))
        if self.watch_inputs:
            self._spawn(self._input_watch_loop())
        if self.traffic is not None or self.hooks is not None:
            self._values_due = True
            self._spawn(self._learn_loop())
        if self.stores is not None and self.watch_stores:
            await self.stores.watch(True)
        if self.run_on_start:
            self._spawn(self._startup_run())

    async def _startup_run(self) -> None:
        """시작 시 자동 점검: 첫 기기 상태 확인과 빌드 계산을 기다린 뒤 실행한다 (기기 미연결이면 기기 플러그인은 보류). 저장된 캡처 세션이 다른 빌드의
        것인지는 빌드를 계산한 뒤에야 알 수 있다 (other_build_session)."""
        if self._device_ready is not None:
            try:
                await asyncio.wait_for(self._device_ready.wait(), timeout=self.device_ready_timeout)
            except asyncio.TimeoutError:
                await self.log(f"기기 상태 확인 지연({int(self.device_ready_timeout)}초 초과) → 자동 점검 먼저 시작", "warn")
        async with self._artifact_lock:                 # start() 가 먼저 띄운 _artifact_task 가 끝날 때까지
            pass
        await self.run_all(by="startup")

    async def stop(self) -> None:
        self._stopping = True
        for ctx in list(self._active_ctx.values()):
            ctx.cancel_event.set()          # 실행 중인 플러그인에 협조 중단 요청 (스레드 강제 종료 불가)
        if self._watch_stop is not None:
            self._watch_stop.set()
        ending = [asyncio.create_task(svc.stop()) for svc in (self.dumps, self.stores) if svc is not None]     # 진행 중인 덤프·저장소 읽기 중단
        await self._stop_services()         # 서비스 정리(세션 종료·분리)를 작업 취소보다 먼저, 서비스별 8초 상한
        for task in ending:
            await task
        for t in list(self._tasks):
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self.values.release()
        failure = self.save_state()
        if failure:
            await self.log(f"종료 전 상태 저장 실패 ({failure}) → 마지막 저장 이후의 판정 유실, 파일 잠금·권한·디스크 공간 확인", "error")

    async def begin_stop(self) -> None:
        """종료 신호를 받은 서버가 열린 요청을 기다리기 전에 부른다: 새 점검을 시작하지 않고(후킹 종료에 따른 미부착 판정 방지) 후킹 서비스를 먼저
        종료한다. 나머지 정리와 오류·시간 초과 안내는 뒤이은 stop() 이 맡는다. 열린 요청이 기다리는 SSH 명령도 이때 멈춘다."""
        self._stopping = True
        if self.target.platform == "ios":
            from . import ssh_session
            await asyncio.to_thread(ssh_session.close_all)
        stop = getattr(self.hooks, "stop", None)
        if not callable(stop):
            return
        try:
            res = stop()
            if inspect.isawaitable(res):
                await asyncio.wait_for(res, self.service_stop_timeout)
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------ 이미 아는 값 (known)
    async def add_value(self, value: Any, label: Any = "", marked: bool = False) -> dict[str, Any]:
        """점검자가 앱에 입력한 값을 등록하고, 저장소·로그·통신을 다시 판정한다. 쓸 수 없는 값이면 known.KnownError. marked: 저장된 자리마다 취약으로 볼 값."""
        row = self.values.add(value, label, now_iso(), marked)
        await self._values_changed("marked" if marked else "added", row.id, marks=marked)
        return {"id": row.id, **await self.values_payload()}

    async def remove_value(self, number: str) -> dict[str, Any]:
        """등록한 값이나 표시를 지운다. 등록해 둔 값에 한 표시이면 표시만 지우고 등록은 남긴다."""
        row = self.values.remove(number)
        await self._values_changed("removed", row.id, marks=isinstance(row, known.Mark) or row.marked and not row.before)
        return {"id": row.id, **await self.values_payload()}

    async def mark_name(self, path: Any, name: Any, label: Any = "") -> dict[str, Any]:
        """파일의 이름 하나(키, 표.열, JSON 경로)를 민감한 자리로 표시한다."""
        row = self.values.mark(path, name, label, now_iso())
        await self._values_changed("marked", row.id, marks=True)
        return {"id": row.id, **await self.values_payload()}

    async def mark_stored(self, table: str, row: int, col: int, scope: str, label: Any = "", rev: int | None = None) -> dict[str, Any]:
        """저장소 표의 칸 하나를 민감하다고 표시한다: 같은 값이 저장된 모든 자리(value) 또는 이 파일의 이 이름(name)."""
        if scope not in ("value", "name"):
            raise known.KnownError(400, "scope 는 value(같은 값) 또는 name(이 이름)")
        place = await self.stores.mark_place(table, row, col, rev)
        if scope == "value":
            made: known.Value | known.Mark = self.values.add(place["value"], label, now_iso(), True)
        elif place["named"]:
            made = self.values.mark(place["path"], place["name"], label, now_iso())
        else:
            raise known.KnownError(400, "로그와 후킹 기록에는 다시 찾을 수 있는 이름이 없음 → 값으로 표시")
        await self._values_changed("marked", made.id, marks=True)
        return {"id": made.id, "scope": scope, "value": made.value if isinstance(made, known.Value) else None, "path": place["path"], "name": place["name"],
                "label": "" if made.label == known.MARKED else made.label, "same": await self.stores.mark_places(made.id, place["at"]), "rev": self.stores.status()["rev"]}

    async def values_payload(self) -> dict[str, Any]:
        """GET /api/values: 아는 값의 목록 (원문)과 지금 근거에서 찾은 자리."""
        rows = self.values.rows()
        places = await asyncio.to_thread(self._value_places)
        told = counts() if callable(counts := getattr(self.stores, "mark_counts", None)) else {}
        return {"rev": self.values.rev, "counts": self._value_counts(rows), "labels": list(known.LABELS), "names": list(self.values.names), "problem": self.values.problem,
                "values": [{"id": v.id, "value": v.value, "label": v.label, "source": v.source, "source_ko": known.SOURCE_KO[v.source], "origin": v.origin,
                            "added": v.added, "secret": v.secret, "removable": v.source != known.CONFIG, "marked": v.marked,
                            "found": places.get(v.value, {"count": 0, "places": []})} for v in rows],
                "marks": [{"id": m.id, "path": m.path, "name": m.name, "label": m.label, "added": m.added, "count": told.get(m.id, 0)} for m in self.values.book.names]}

    @staticmethod
    def _value_counts(rows: Iterable[known.Value]) -> dict[str, int]:
        counts = dict.fromkeys(known.SOURCES, 0)
        for row in rows:
            counts[row.source] += 1
        return counts

    def _value_places(self) -> dict[str, dict[str, Any]]:
        """값마다 지금 근거의 어느 점검에 나오는지 (작업 스레드). 기기나 통신을 다시 읽지 않는다."""
        rows = [(item_id, check, result.get("evidence") or ()) for item_id, st in list(self.states.items()) for check, result in list(st.results.items())]
        mark = (known.digest(), rows)          # 같은 근거 목록은 내용을 비교하지 않으므로 값싸다. 실행 시각은 초 단위라 표지로 쓸 수 없다
        if self._values_places is not None and self._values_places[0] == mark:
            return self._values_places[1]
        out: dict[str, dict[str, Any]] = {}
        for item_id, check, evidence in rows:
            for line in evidence:
                for value in {m.value.value for m in known.find(line)}:
                    row = out.setdefault(value, {"count": 0, "places": []})
                    row["count"] += 1
                    place = next((p for p in row["places"] if (p["item"], p["check"]) == (item_id, check)), None)
                    if place is not None:
                        place["count"] += 1
                    elif len(row["places"]) < VALUE_PLACES:
                        row["places"].append({"item": item_id, "title": self.items[item_id].title, "check": check, "count": 1, "line": line[:300]})
        self._values_places = (mark, out)
        return out

    async def _values_changed(self, change: str, number: str = "", again: bool = True, marks: bool = False) -> None:
        """목록 변경을 알리고, 이미 판정한 저장소·로그·통신을 새 목록으로 다시 판정한다. 아직 점검하지 않은 항목은 시작하지 않는다.
        marks: 점검자의 표시만 바뀜. 읽어 둔 저장소 표에는 바로 적용하고 필요한 파일만 다시 읽는다."""
        if callable(apply := getattr(self.stores, "apply_marks", None)):
            await apply()
        await self._publish({"type": "values", "ts": now_iso(), "rev": self.values.rev, "change": change, "id": number, "counts": self._value_counts(self.values.rows())})
        if not again or not self._started:
            return
        if change != "learned":              # 바로 다시 점검할 수 없는 항목(기기 미연결, 판정 고정)은 이전 양호를 그대로 두지 않고, 결과가 표시 전의 것인지 적는다
            held = {iid for iid, st in self.states.items() if st.locked} if self.device_connected else None
            for item_id in self._reassess("values", only=held):
                await self._publish_item(item_id)
        for item_id, item in self.items.items():
            running = item_id in self._running          # 첫 점검이 끝나기 전에 바뀐 목록도 끝난 뒤 한 번 더 판정한다
            if names := {s.name for s in item.checks if s.name in VALUE_CHECKS and (running or s.name in self.states[item_id].results)}:
                self.trigger_checks(item_id, names, by="values")
        if self.stores is not None and callable(rebuild := getattr(self.stores, "rebuild", None)):
            self._spawn(rebuild(marks=True) if marks else rebuild())

    async def _learn_loop(self) -> None:
        """통신과 후킹 기록에서 뜻이 분명한 이름의 값을 모은다. 새 기록이 있을 때만 읽는다."""
        while True:
            await asyncio.sleep(LEARN_INTERVAL)
            if self._stopping or not self._values_due:
                continue
            self._values_due = False
            try:
                found = await asyncio.to_thread(self._learnable)
            except Exception as e:  # noqa: BLE001 - 기록 하나를 읽지 못해도 점검은 계속한다
                await self.log(f"통신·후킹 기록에서 아는 값 모으기 실패: {type(e).__name__}: {e}", "warn")
                continue
            before = self.values.rev
            again = self.values.learn(found)
            if self.values.rev != before:
                await self._values_changed("learned", again=again)

    def _learnable(self) -> list[known.Value]:
        """아직 보지 않은 플로우와 후킹 이벤트에서 배울 값 (작업 스레드)."""
        found: list[known.Value] = []
        learner, traffic, hooks = self.values.learner, self.traffic, self.hooks
        if callable(getattr(traffic, "snapshot_for", None)):
            score = getattr(getattr(traffic, "config", None), "min_attribution", 0.6)
            body = getattr(getattr(traffic, "store", None), "body", None)
            for flow in traffic.snapshot_for(min_score=score):
                mark = f"{flow.id}:{(flow.response or {}).get('status')}"          # 응답은 나중에 올 수 있다
                if mark not in learner.flows:
                    learner.flows.add(mark)
                    found += known.from_flow(flow, (lambda side, number=flow.id: body(number, side)) if callable(body) else None)
        session = str(getattr(hooks, "session_id", None) or "")          # 지난 실행에서 복원한 기록은 앱에 다시 부착할 때까지 세션이 없다
        if callable(getattr(hooks, "events", None)):
            events = hooks.events(since_seq=learner.seq.get(session, 0), kinds=("evidence",), limit=5000)
            self._values_due = self._values_due or len(events) == 5000          # 나머지는 다음 차례에 읽는다
            for event in events:
                learner.seq[session] = max(learner.seq.get(session, 0), int(event.seq))
                found += known.from_event(event)
        return found

    # ------------------------------------------------------------------ services (hooks / traffic)
    def _services(self) -> list[tuple[str, Any]]:
        """주입된 서비스 목록 [(키, 객체)] (없는 서비스는 제외)."""
        return [(key, svc) for key, svc in (("hooks", self.hooks), ("traffic", self.traffic)) if svc is not None]

    async def _service_task(self, key: str, svc: Any) -> None:
        """서비스 본 작업: run(bridge) 가 stop() 까지 돈다. 예외는 로그로 남기고 엔진은 계속 동작한다."""
        try:
            await svc.run(self._bridge)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            if not self._stopping:
                await self.log(f"{SERVICE_LABELS[key]} 서비스 작업 종료: {type(e).__name__}: {e} → 서비스 상태 확인 (xraygun doctor)",
                               "error", category=SERVICE_LOG_CATEGORY[key])

    async def _stop_services(self) -> None:
        for task in list(self._service_tasks.values()):
            if not task.done() and _task_not_started(task):
                # 시작 직후 종료: 루프가 아직 서비스 작업을 한 번도 돌리지 않음 → run() 에 들어가기 전에 취소. 늦게 시작한 run() 은 대기
                # 이벤트를 새로 만들어 아래 stop() 의 종료 요청을 잃고 종료 상한(서비스별 8초)까지 기다리게 했음 (stop() 은 그대로 호출해 자원 정리)
                task.cancel()
        for key, svc in self._services():
            label, category = SERVICE_LABELS[key], SERVICE_LOG_CATEGORY[key]
            task = self._service_tasks.get(key)
            if key == "traffic":
                end = getattr(svc, "end_active_session", None)
                if callable(end):
                    try:
                        res = end("server-stop")
                        if inspect.isawaitable(res):
                            await asyncio.wait_for(res, self.service_stop_timeout)
                    except Exception as e:  # noqa: BLE001
                        await self.log(f"{label} 캡처 세션 종료 오류: {type(e).__name__}: {e} → 강제 진행", "warn", category=category)
            stop = getattr(svc, "stop", None)
            if not callable(stop):
                continue
            started = time.monotonic()
            try:
                res = stop()
                if inspect.isawaitable(res):
                    await asyncio.wait_for(res, self.service_stop_timeout)
            except asyncio.TimeoutError:
                await self.log(f"{label} 서비스 종료 시간 초과 → 강제 진행", "warn", category=category)
            except Exception as e:  # noqa: BLE001
                await self.log(f"{label} 서비스 종료 오류: {type(e).__name__}: {e} → 강제 진행", "warn", category=category)
            # run(bridge) 는 stop() 뒤 스스로 돌아오는 것이 계약이므로 남은 예산 안에서 정상 종료를 기다린 뒤에야 작업을 취소한다
            if task is not None and not task.done():
                remaining = max(0.05, self.service_stop_timeout - (time.monotonic() - started))
                await asyncio.wait({task}, timeout=remaining)

    async def _notify_services_device(self, connected: bool) -> None:
        for key, svc in self._services():
            fn = getattr(svc, "on_device", None)
            if not callable(fn):
                continue
            try:
                res = fn(connected)
                if inspect.isawaitable(res):
                    await res
            except Exception as e:  # noqa: BLE001
                await self.log(f"{SERVICE_LABELS[key]} 서비스 기기 상태 반영 오류: {type(e).__name__}: {e}", "warn",
                               category=SERVICE_LOG_CATEGORY[key])

    def _service_status(self, key: str) -> dict[str, Any] | None:
        """서비스 status() 사전 (없으면 None). status() 가 예외를 내면 1회 경고 후 None."""
        svc = self.hooks if key == "hooks" else self.traffic
        fn = getattr(svc, "status", None) if svc is not None else None
        if not callable(fn):
            return None
        try:
            status = fn()
        except Exception as e:  # noqa: BLE001
            if key not in self._status_warned:
                self._status_warned.add(key)
                self._record(f"{SERVICE_LABELS[key]} 서비스 상태 조회 오류: {type(e).__name__}: {e}", "warn",
                             category=SERVICE_LOG_CATEGORY[key])
            return None
        return status if isinstance(status, dict) else None

    def _hooks_reachable(self) -> bool:
        """후킹 서비스 자체의 도달성 (부착·앱 대기·관측 버퍼 보유 분리 상태). 서비스가 없거나 오류이면 False."""
        fn = getattr(self.hooks, "reachable", None) if self.hooks is not None else None
        if not callable(fn):
            return False
        try:
            return bool(fn())
        except Exception:  # noqa: BLE001
            return False

    def _deferred_now(self, name: str) -> bool:
        """스펙을 지금 보류해야 하는지. 기기 플러그인만 대상이며 hook.* 는 기기 백엔드 또는 후킹 서비스 중 하나만 도달 가능해도 실행한다."""
        if not is_device_check(name):
            return False
        if name.startswith("hook."):
            return not (self.device_connected or self._hooks_reachable())
        return not self.device_connected

    def _specs_by_prefix(self, prefix: str) -> dict[str, list[CheckSpec]]:
        out: dict[str, list[CheckSpec]] = {}
        for iid, item in self.items.items():
            specs = [s for s in item.checks if s.name.startswith(prefix)]
            if specs:
                out[iid] = specs
        return out

    def _call_on_loop(self, fn: Any, *args: Any) -> bool:
        """루프 스레드가 아니면 fn(*args) 를 루프로 넘기고 True. 루프 스레드이거나 루프가 없으면 False (호출자가 직접 실행)."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return False
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            return False
        try:
            loop.call_soon_threadsafe(fn, *args)
        except RuntimeError:
            return False
        return True

    def trigger_checks(self, item_id: str, names: set[str] | Iterable[str], by: str = "hook") -> None:
        """서비스가 요청하는 항목 재점검: names ∩ 항목 스펙만 실행한다. 실행 중이면 완료 후 1회 재실행하도록 모아 둔다.

        by 는 hook / hook-end / flow / flow-end 등 자동 실행 주체이며 updated_by 에 auto(<by>) 로 남는다. 잠금·해당없음 항목과
        종료 중인 엔진은 무시한다. 루프 스레드 밖에서 불리면 루프로 넘긴다.
        """
        wanted_names = set(names)
        if self._call_on_loop(self.trigger_checks, item_id, wanted_names, by):
            return
        if self._stopping or not self._started:
            return
        item = self.items.get(item_id)
        st = self.states.get(item_id)
        if item is None or st is None or st.locked or st.status == Status.NA:
            return
        wanted = wanted_names & {s.name for s in item.checks}
        if not wanted:
            return
        if item_id in self._running:
            self._pending_triggers.setdefault(item_id, set()).update(wanted)
            self._pending_trigger_by[item_id] = str(by)
            return
        specs = [s for s in item.checks if s.name in wanted]
        self._spawn(self.run_item(item_id, checks=specs, by=str(by)))

    def _run_pending_triggers(self, item_id: str) -> None:
        """run_item 완료 후 실행 중에 모아 둔 trigger_checks 요청을 1회 재실행한다."""
        names = self._pending_triggers.pop(item_id, None)
        by = self._pending_trigger_by.pop(item_id, "hook")
        if not names or self._stopping:
            return
        item = self.items.get(item_id)
        st = self.states.get(item_id)
        if item is None or st is None or st.locked or st.status == Status.NA:
            return
        specs = [s for s in item.checks if s.name in names]
        if specs:
            self._spawn(self.run_item(item_id, checks=specs, by=by))

    def hooks_reachable_changed(self, reachable: bool) -> None:
        """후킹 서비스 도달성 변경 통지 (서비스가 reachable() 값이 바뀔 때마다 호출). 보류 중인 hook.* 스펙 재실행·대기 비고 갱신."""
        if self._call_on_loop(self.hooks_reachable_changed, reachable):
            return
        if self._loop is None or self._stopping or not self._started:
            return
        self._spawn(self._apply_hooks_reachable(bool(reachable)))

    async def _apply_hooks_reachable(self, reachable: bool) -> None:
        if reachable:
            for item in self.items.values():
                st = self.states[item.id]
                hook_names = {s.name for s in item.checks if s.name.startswith("hook.")}
                if not hook_names:
                    continue
                pending = set(self._deferred.get(item.id, set())) & hook_names
                if item.id in self._deferred:
                    remaining = set(self._deferred[item.id]) - hook_names
                    if remaining:
                        self._deferred[item.id] = remaining
                    else:
                        del self._deferred[item.id]
                if item.id in self._device_waiting:
                    still = [s.name for s in item.checks if self._deferred_now(s.name)]
                    if still:
                        if not st.note_manual:
                            st.note = self._waiting_note(st, still)
                    else:
                        self._device_waiting.discard(item.id)
                        if not st.note_manual:
                            st.note = st.auto_summary
                    await self._publish_item(item.id)
                if not pending or st.locked or st.status == Status.NA or item.id in self._running:
                    continue
                specs = [s for s in item.checks if s.name in pending]
                if specs:
                    self._spawn(self.run_item(item.id, checks=specs, by="hook"))
            return
        if self.device_connected:
            return
        for item in self.items.values():
            st = self.states[item.id]
            if st.locked or st.status == Status.NA:
                continue
            names = [s.name for s in item.checks if self._deferred_now(s.name)]
            if not any(n.startswith("hook.") for n in names):
                continue
            self._device_waiting.add(item.id)
            if not st.note_manual:
                st.note = self._waiting_note(st, names)
            await self._publish_item(item.id)

    def _autobind_hooks(self) -> None:
        """프로젝트 후킹 스크립트의 머리말 items 를 hook.observe 스펙에 연결한다 (메모리 내, hooks.autobind 가 켜진 경우).

        서비스의 scripts() 목록(name, origin, items, mode)만 읽는다. observe/custom 모드의 프로젝트 스크립트가 대상이며,
        항목에 hook.observe 스펙이 있으면 scripts 목록에 이름을 추가하고, 없으면 새 스펙을 붙인다 (manual 항목은 hybrid 로 승격).
        알 수 없는 항목 ID 는 1회 경고한다. start() 가 _seed_schedule() 전에 호출하므로 새 스펙도 주기 예약된다.
        """
        svc = self.hooks
        if svc is None:
            return
        autobind = getattr(getattr(svc, "config", None), "autobind", None)
        if autobind is None:
            autobind = getattr(svc, "autobind", True)
        if not autobind:
            return
        scripts_fn = getattr(svc, "scripts", None)
        if not callable(scripts_fn):
            return
        try:
            catalogue = list(scripts_fn() or [])
        except Exception as e:  # noqa: BLE001
            self._log_soon(f"후킹 스크립트 목록 조회 실패 ({type(e).__name__}: {e}) → 사용자 스크립트 자동 연결 생략", "warn",
                           category="hook")
            return
        unknown_logged = self._autobind_unknown_logged
        for entry in catalogue:
            name = str(_field(entry, "name") or "").strip()
            origin = str(_field(entry, "origin") or "")
            mode = str(_field(entry, "mode") or "custom")
            items = _field(entry, "items") or []
            if not name or origin != "project" or mode not in ("observe", "custom") or not isinstance(items, (list, tuple)):
                continue
            for raw_id in items:
                iid = str(raw_id).strip()
                item = self.items.get(iid) or self.items.get(iid.upper())
                if item is None:
                    if (iid, name) not in unknown_logged:
                        unknown_logged.add((iid, name))
                        self._log_soon(f"알 수 없는 항목 ID: {iid} ({name}) → 머리말 items 확인", "warn", category="hook")
                    continue
                st = self.states.get(item.id)
                if st is not None and st.status == Status.NA:
                    continue
                spec = next((s for s in item.checks if s.name == AUTOBIND_SPEC["name"]), None)
                if spec is not None:
                    scripts = spec.params.get("scripts")
                    if not isinstance(scripts, list):
                        single = spec.params.pop("script", None)
                        scripts = [str(single)] if single else ([str(scripts)] if scripts else [])
                        spec.params["scripts"] = scripts
                    if name not in scripts:
                        scripts.append(name)
                        self._log_soon(f"사용자 스크립트 자동 연결: {name} → {item.id} (hook.observe, 기존 스펙에 추가)", "info",
                                       category="hook")
                    continue
                item.checks.append(CheckSpec(AUTOBIND_SPEC["name"], params={"scripts": [name], "absent_status": "review"},
                                             interval=AUTOBIND_SPEC["interval"], timeout=AUTOBIND_SPEC["timeout"]))
                if item.method == "manual":
                    item.method = "hybrid"
                self._log_soon(f"사용자 스크립트 자동 연결: {name} → {item.id} (hook.observe)", "info", category="hook")

    def _hooks_scripts_dir(self) -> Path | None:
        """후킹 서비스가 감시하는 저장 스크립트 디렉터리 (서비스의 scripts_dir 또는 config.scripts_dir). 없으면 None."""
        svc = self.hooks
        if svc is None:
            return None
        raw = getattr(svc, "scripts_dir", None) or getattr(getattr(svc, "config", None), "scripts_dir", None)
        if not raw:
            return None
        path = Path(str(raw)).expanduser()
        try:
            return path.resolve()
        except OSError:
            return path

    def _under_scripts_dir(self, path: str) -> bool:
        root = self._hooks_scripts_dir()
        if root is None:
            return False
        p = Path(path)
        candidates = [p]
        try:
            candidates.append(p.resolve())
        except OSError:
            pass
        return any(c == root or root in c.parents for c in candidates)

    # ------------------------------------------------------------------ manual evidence pins
    def pin_evidence(self, item_id: str, kind: str, ref: str, note: str | None = None, action: str = "pin") -> ItemState:
        """점검자가 플로우(kind=flow, ref=플로우 id) 또는 후킹 이벤트(kind=hook, ref=<세션>:<seq>)를 항목 증적으로 지정·해제한다.
        세션을 생략한 후킹 참조는 세션을 붙여 저장한다 (HookService.event_ref).

        동기 메서드(루프 스레드): 항목 이벤트 발행은 루프에 예약하고 상태 파일은 즉시 저장한다. 라벨은 지정 시점의 서비스 데이터로
        만든다. 오류: 알 수 없는 항목·종류·action 과 상한 초과는 ValueError, 서비스가 모르는 참조와 지정되지 않은
        참조의 해제는 KeyError('알 수 없는 증적 참조: ...'). 항목당 PINNED_LIMIT 건, 같은 (kind, ref) 재지정은 비고·시각만 갱신.
        """
        if item_id not in self.items:
            raise ValueError(f"알 수 없는 항목: {item_id}")
        if kind not in PINNED_KINDS:
            raise ValueError(f"증적 종류는 {' 또는 '.join(PINNED_KINDS)} (현재 값: {kind!r})")
        if action not in ("pin", "unpin"):
            raise ValueError(f"action 은 pin 또는 unpin (현재 값: {action!r})")
        ref_text = str(ref or "").strip()
        if not ref_text:
            raise ValueError("증적 참조 없음 → 플로우 id 또는 후킹 이벤트 참조(<세션>:<seq>) 지정")
        st = self.states[item_id]
        item = self.items[item_id]
        label = self._pin_label(kind, ref_text) if action == "pin" else ""
        event_ref = getattr(self.hooks, "event_ref", None) if kind == "hook" else None
        full_ref = event_ref(ref_text) if callable(event_ref) else ref_text
        refs = (full_ref,) if action == "pin" else (ref_text, full_ref)          # 세션 없이 저장된 이전 지정도 해제 가능
        existing = next((p for ref in refs for p in st.pinned if p.get("kind") == kind and p.get("ref") == ref), None)
        ref_text = str(existing["ref"]) if existing is not None else full_ref
        if action == "unpin":
            if existing is None:
                raise KeyError(f"알 수 없는 증적 참조: {ref_text}")
            st.pinned = [p for p in st.pinned if p is not existing]
            label = str(existing.get("label") or ref_text)
            verb = "증적 해제"
        else:
            if existing is not None:
                existing["label"] = label
                existing["note"] = str(note or existing.get("note") or "")
                existing["ts"] = now_iso()
            else:
                if len(st.pinned) >= PINNED_LIMIT:
                    raise ValueError(f"지정 증적 상한 초과 ({PINNED_LIMIT}건)")
                st.pinned.append({"kind": kind, "ref": ref_text, "label": label, "note": str(note or ""), "ts": now_iso(),
                                  "by": "manual"})
            verb = "증적 지정"
        self._push_history(st, "manual", "pin", note=f"{verb}: {kind} {ref_text}")
        self._log_soon(f"{item_id} {item.title}: {verb} {ref_text} ({_clip(label, LOCKED_LOG_LIMIT)})", "info", item_id,
                       category="hook" if kind == "hook" else "flow")
        self._schedule(self._publish_item(item_id))
        self.save_state()
        return st

    def _pin_label(self, kind: str, ref: str) -> str:
        """지정 시점의 한 줄 라벨. 서비스가 참조를 모르면 KeyError (서버는 404 '알 수 없는 증적 참조')."""
        svc = self.traffic if kind == "flow" else self.hooks
        getter = getattr(svc, "get" if kind == "flow" else "event", None) if svc is not None else None
        if not callable(getter):
            raise KeyError(f"알 수 없는 증적 참조: {ref}")
        try:
            obj = getter(ref)
        except Exception:  # noqa: BLE001 - 서비스 조회 오류는 '없음' 으로 처리
            obj = None
        if obj is None:
            raise KeyError(f"알 수 없는 증적 참조: {ref}")
        return _clip(describe_flow(obj) if kind == "flow" else describe_hook_event(obj), PIN_LABEL_LIMIT)

    def _schedule(self, coro: Any) -> None:
        """코루틴을 엔진 루프에 예약한다 (루프 스레드면 즉시 작업 생성, 다른 스레드면 call_soon_threadsafe). 루프가 없으면 닫는다."""
        loop = self._loop
        if loop is None or loop.is_closed():
            coro.close()
            return
        if not self._call_on_loop(lambda c=coro: self._spawn(c)):
            try:
                self._spawn(coro)
            except RuntimeError:
                coro.close()

    def add_startup_note(self, msg: str, level: str = "warn") -> None:
        """엔진 시작 로그 직후 송출할 안내를 등록한다 (시작 전에는 보관, 시작 후에는 즉시 기록)."""
        if self._started:
            self._record(msg, level)
        else:
            self._startup_notes.append((msg, level))

    def backend_description(self) -> str:
        backend = self._backend()
        return getattr(backend, "description", None) or "-"

    def _backend(self) -> Any:
        return self.adb if self.target.platform == "android" else self.ios

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        return t

    def _apply_platform_na(self) -> None:
        for iid, item in self.items.items():
            st = self.states[iid]
            if self.target.platform not in item.platform and st.status == Status.PENDING:
                st.status = Status.NA
                st.auto_summary = f"대상 플랫폼({self.target.platform})에 해당 없음"
                if not st.note_manual:
                    st.note = st.auto_summary
                st.updated_by = "auto(platform)"

    # ------------------------------------------------------------------ events
    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=2000)
        self._subs.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subs.discard(q)

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    async def _publish(self, event: dict[str, Any]) -> None:
        event.setdefault("seq", self._next_seq())
        self._values_due = self._values_due or event.get("type") in ("flows", "hook_events")
        for q in list(self._subs):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                self._resync(q)

    def _resync(self, q: asyncio.Queue) -> None:
        """구독자 큐 포화(소비자 지연): 밀린 이벤트를 비우고 최신 스냅샷 1건으로 재동기화한다.

        이벤트를 무음으로 버리면 클라이언트 화면이 세션 내내 어긋나므로, 경고를 기록하고 전체 상태를 다시 보낸다.
        """
        dropped = 0
        while True:
            try:
                q.get_nowait()
                dropped += 1
            except asyncio.QueueEmpty:
                break
        self._record(f"구독자 이벤트 큐 포화 → 밀린 이벤트 {dropped}건 폐기 후 스냅샷으로 재동기화", "warn")
        snap = self.snapshot()
        snap["resync"] = True
        try:
            q.put_nowait(snap)
        except asyncio.QueueFull:  # pragma: no cover - 방금 비운 큐
            pass

    async def _publish_item(self, item_id: str) -> None:
        # ts: 로그 이벤트와 같은 발행 시각 (클라이언트의 이벤트 정렬·표시용, 상태 갱신 시각 updated_at 과 별개)
        await self._publish({"type": "item", "ts": now_iso(), "item": self.item_payload(item_id),
                             "summary": self.summary()})

    async def _publish_device(self, **extra: Any) -> None:
        event: dict[str, Any] = {"type": "device", "device": dict(self._device), "ts": now_iso()}
        event.update(extra)
        await self._publish(event)

    def _record(self, msg: str, level: str = "info", item_id: str | None = None, category: str | None = None) -> dict[str, Any]:
        """로그 버퍼에만 기록 (이벤트 발행 없음). category 는 로그 출처(hook/flow/device 등, 대시보드 필터용)이며 없으면 null 로 기록된다."""
        entry = {"ts": now_iso(), "level": level, "msg": msg, "item": item_id, "category": category}
        self.logs.append(entry)
        if self._stopping and level == "error" and item_id is None and msg not in self.stop_errors:
            self.stop_errors.append(msg)
        return entry

    async def log(self, msg: str, level: str = "info", item_id: str | None = None, category: str | None = None) -> None:
        entry = self._record(msg, level, item_id, category)
        await self._publish({"type": "log", "log": entry})

    def _log_soon(self, msg: str, level: str = "info", item_id: str | None = None, category: str | None = None) -> None:
        """동기 코드(save_state 등)에서 호출: 버퍼에 기록하고 이벤트 루프가 살아 있으면 로그 이벤트를 발행한다."""
        entry = self._record(msg, level, item_id, category)
        loop = self._loop
        if loop is None or loop.is_closed() or not loop.is_running():
            return
        try:
            loop.call_soon_threadsafe(lambda: self._spawn(self._publish({"type": "log", "log": entry})))
        except RuntimeError:
            pass

    def _thread_log(self, msg: str, level: str = "info", item_id: str | None = None, category: str | None = None) -> None:
        """플러그인(워커 스레드)에서 호출되는 로그 함수. 엔진이 item_id 를 바인딩해 로그 항목이 점검 항목과 연결된다."""
        if self._loop and not self._loop.is_closed():
            try:
                self._loop.call_soon_threadsafe(lambda: self._spawn(self.log(msg, level, item_id, category)))
            except RuntimeError:
                self._record(msg, level, item_id, category)

    # ------------------------------------------------------------------ snapshot
    def item_payload(self, item_id: str) -> dict[str, Any]:
        item = self.items[item_id]
        st = self.states[item_id]
        d = item.to_dict()
        d["checks"] = [c for c, spec in zip(d["checks"], item.checks) if self._schedulable(spec)]      # 이 플랫폼에서 실행하지 않는 점검은 알리지 않는다
        d["group_title"] = self.checklist.group_title(item.group)
        d["state"] = st.to_dict()
        d["running"] = item_id in self._active                                  # 플러그인 스레드 실행 중
        d["queued"] = item_id in self._running and item_id not in self._active  # 실행 슬롯 대기 (표시: 대기)
        d["device_wait"] = item_id in self._device_waiting                      # 기기 미연결로 기기 플러그인 보류
        # 수동 판정 고정 항목은 스케줄러가 건너뛰므로 예약이 남아 있어도 카운트다운을 내보내지 않는다
        d["next_run"] = None if st.locked else self._next_run_in(item_id)
        d["files"] = self._result_files(st)
        d.update(self._finding(item_id))                                        # 제목·위험·대표 값·노출 수 (findings.payload)
        return d

    def item_detail(self, item_id: str) -> dict[str, Any]:
        """GET /api/items/{id}: 목록의 한 줄에 근거 표(findings, 앞의 200행과 전체 수), 점검 조건 줄(notes), 설명(explain)을 더한 것."""
        item, st = self.items[item_id], self.states[item_id]
        rows = findings.rows(item, st, limit=sys.maxsize)
        return {**self.item_payload(item_id), "findings": rows[:findings.ROW_LIMIT], "findings_total": len(rows), "notes": findings.notes(item, st),
                "explain": knowledge.explain(item_id, self.target.platform)}

    def _finding(self, item_id: str) -> dict[str, Any]:
        """항목의 근거 요약. 이벤트마다 모든 항목의 요약이 필요하므로(summary) 상태와 결과 행이 그대로면 지난 값을 쓴다. 결과 행은 점검이 끝날 때
        새 사전으로 바뀌고, 제자리에서 바뀌는 값(basis, stale)은 요약에 쓰이지 않는다."""
        st = self.states[item_id]
        rows = list(st.results.values())
        seen = self._found.get(item_id)
        if seen is None or seen[0] != st.status or len(seen[1]) != len(rows) or any(a is not b for a, b in zip(seen[1], rows)):
            seen = self._found[item_id] = (st.status, rows, findings.payload(self.items[item_id], st, self.target.platform))
        return seen[2]

    @staticmethod
    def _result_files(st: ItemState) -> list[dict[str, str]]:
        """플러그인이 evidence_dir 에 남긴 파일(CheckResult.data['files'], evidence_dir 기준 상대 경로) 목록과 제공 URL."""
        out: list[dict[str, str]] = []
        for check, r in st.results.items():
            data = r.get("data") if isinstance(r, dict) else None
            files = data.get("files") if isinstance(data, dict) else None
            if not isinstance(files, (list, tuple)):
                continue
            for f in files:
                if isinstance(f, str) and f.strip():
                    rel = f.replace("\\", "/").lstrip("/")
                    out.append({"check": str(check), "path": rel, "url": "/evidence/" + quote(rel)})
        return out

    def _next_run_in(self, item_id: str) -> int | None:
        due = [v for (iid, _), v in self._next_run.items() if iid == item_id]
        if not due:
            return None
        return max(0, int(min(due) - time.monotonic()))

    @property
    def device_connected(self) -> bool:
        return bool(self._device.get("connected", True))

    def summary(self) -> dict[str, Any]:
        counts = {s.value: 0 for s in Status}
        for st in self.states.values():
            counts[st.status.value] += 1
        total = len(self.states)
        applicable = total - counts["na"]
        done = counts["pass"] + counts["fail"]
        fail_high = sum(1 for iid, st in self.states.items()
                        if st.status == Status.FAIL and self.items[iid].severity == "high")
        found = {iid: self._finding(iid) for iid in self.states}
        lanes = {iid: (found[iid]["lane"], st.status.value) for iid, st in self.states.items()}
        split = findings.split(lanes.values())                                   # 결과와 수동 점검표로 나눈 수 (합은 total)
        suspect = sum(f["suspect"] for f in found.values() if f["lane"] == findings.RESULT)
        groups = []
        for g in self.checklist.groups:
            ids = [iid for iid, it in self.items.items() if it.group == g["id"]]
            gc = {s.value: 0 for s in Status}
            for iid in ids:
                gc[self.states[iid].status.value] += 1
            groups.append({"id": g["id"], "title": g["title"], "total": len(ids),
                           "applicable": len(ids) - gc["na"], "done": gc["pass"] + gc["fail"],
                           "fail": gc["fail"], "review": gc["review"], "counts": gc,
                           "results": findings.split(lanes[iid] for iid in ids)["results"]})
        return {"counts": counts, "total": total, "applicable": applicable, "done": done,
                "progress": (done / applicable) if applicable else 0.0, "fail_high": fail_high,
                "review_suspect": suspect, "review_manual": split["results"]["counts"]["review"] - suspect,     # 결과의 확인필요: 의심할 근거가 있는 항목, 직접 확인할 항목
                **split,
                "exposed": sum(f["exposed_count"] for f in found.values()),
                "groups": groups, "running": len(self._active), "queued": len(self._running - self._active),
                "device": dict(self._device)}

    def engine_info(self) -> dict[str, Any]:
        """엔진 설정·상태 요약 (GET /api/device 의 engine, snapshot 의 engine).

        hooks/traffic 은 서비스 status() 의 §6.6 요약(_hooks_summary/_traffic_summary, 서비스 없으면 None)이다. 스크립트 머리말 params,
        1차 도메인 목록 같은 상세 값은 싣지 않는다 (전체 상태: snapshot()["hooks"/"traffic"], GET /api/hooks, GET /api/flows/stats).
        """
        return {"max_parallel": self.max_parallel, "device_poll": self.device_poll, "watch_inputs": self.watch_inputs,
                "watch_mode": self._watch_mode, "hooks": _hooks_summary(self._service_status("hooks")),
                "traffic": _traffic_summary(self._service_status("traffic"))}

    def snapshot(self) -> dict[str, Any]:
        return {
            "type": "snapshot",
            "project": self.project_name,
            "target": self.target.to_dict(),
            "backend": self.backend_description(),
            "checklist": self.checklist.to_dict(),
            "standards": self._standards,
            "items": [self.item_payload(i) for i in self.items],
            "summary": self.summary(),
            "device": dict(self._device),
            "environment": self._environment,
            "artifact": self._artifact,
            "engine": self.engine_info(),
            "hooks": self._service_status("hooks"),       # 후킹 서비스 status() (서비스 없으면 null)
            "traffic": self._service_status("traffic"),   # 트래픽 서비스 status() (서비스 없으면 null)
            "dumps": self.dumps.status() if self.dumps is not None else None,   # 덤프 실행 상태 (목록은 GET /api/dumps)
            "stores": self.stores.status() if self.stores is not None else None,   # 저장소 읽기 상태 (목록과 값은 GET /api/stores)
            "logs": list(self.logs)[-200:],
            "ts": now_iso(),
            "seq": self._next_seq(),
        }

    # ------------------------------------------------------------------ manual verdict
    async def set_status(self, item_id: str, status: Status | str | None, note: str | None = None,
                         by: str = "manual") -> ItemState:
        if item_id not in self.items:
            raise KeyError(item_id)
        st = self.states[item_id]
        prev = st.status
        was_run = bool(st.results) or st.updated_at is not None
        if status is not None:
            status = Status(status)
            if status == Status.RUNNING:
                raise ValueError("running 상태는 수동 설정 불가 (자동 점검 실행 중에만 표시되는 상태)")
            st.status = status
            if status == Status.PENDING:
                # 초기화: 결과·증적과 플러그인 누적 상태(logcat 커서, 누적 탐지 수 등)를 함께 비운다
                st.locked = False
                if item_id in self._before:
                    self._before[item_id] = (Status.PENDING, False)
                st.results = {}
                st.evidence = []
                st.auto_summary = ""
                self._reset_plugin_state(item_id)
                self._deferred.pop(item_id, None)
                self._device_waiting.discard(item_id)
                if note is None:
                    st.note = ""
                    st.note_manual = False
                item = self.items[item_id]
                if item.checks and (self.run_on_start or was_run):
                    self._rerun.add(item_id)        # 다음 스케줄러 틱에 전체 스펙(1회성 포함) 재실행
                else:
                    self._reseed_item(item_id)      # 자동 시작 꺼짐 + 미실행 항목: 주기 스펙만 정상 주기로 예약
            else:
                st.locked = True
                self._rerun.discard(item_id)
                self._clear_schedule(item_id)   # 고정 중에는 주기 점검 예약 없음 (모든 클라이언트에서 카운트다운 제거)
        if note is not None:
            text = str(note)
            if text.strip():
                st.note, st.note_manual = text, True
            else:
                st.note, st.note_manual = st.auto_summary, False   # 비고 삭제 → 자동 요약 표시로 복귀
        st.updated_at = now_iso()
        st.updated_by = by
        if status is not None:
            self._push_history(st, by, "manual" if status != prev else "confirm")
        elif note is not None:
            self._push_history(st, by, "note")
        item = self.items[item_id]
        label = STATUS_KO[st.status.value]
        await self.log(f"{item_id} {item.title}: {label} (수동 판정{' 고정' if st.locked else ' 해제'})"
                       + (f" - {st.note}" if st.note else ""), _LEVEL_BY_STATUS.get(st.status.value, "info"), item_id)
        await self._publish_item(item_id)
        self.save_state()
        return st

    def _push_history(self, st: ItemState, by: str, kind: str = "auto", note: str | None = None) -> None:
        """이력 추가. kind: auto(자동 점검 상태 변화) / manual(수동 판정 변경) / confirm(같은 상태 확정) / note(비고만 변경) /
        pin(수동 지정 증적 변경). note 를 주지 않으면 항목 비고를 기록한다."""
        text = st.note if note is None else note
        st.history.append({"ts": now_iso(), "status": st.status.value, "by": by, "note": text[:200], "kind": kind})
        if len(st.history) > HISTORY_LIMIT:
            del st.history[:-HISTORY_LIMIT]

    def _reset_plugin_state(self, item_id: str) -> None:
        """항목의 플러그인별 영속 상태와 주기 예약을 비우고 서비스의 항목별 라우팅 상태도 초기화한다 (관측 버퍼·pinned 는 유지)."""
        for key in [k for k in self._ctx_state if k[0] == item_id]:
            del self._ctx_state[key]
        self._clear_schedule(item_id)
        for key, svc in self._services():
            fn = getattr(svc, "reset_item", None)
            if not callable(fn):
                continue
            try:
                fn(item_id)
            except Exception as e:  # noqa: BLE001
                self._record(f"{SERVICE_LABELS[key]} 서비스 항목 초기화 오류 ({item_id}): {type(e).__name__}: {e}", "warn",
                             category=SERVICE_LOG_CATEGORY[key])

    def _clear_schedule(self, item_id: str) -> None:
        """항목의 주기 점검 예약(_next_run)을 모두 제거한다. 잠금 해제 재점검(run_item unlock) 시 다시 예약된다."""
        for key in [k for k in self._next_run if k[0] == item_id]:
            del self._next_run[key]

    def _reseed_item(self, item_id: str) -> None:
        now = time.monotonic()
        for spec in self.items[item_id].checks:
            if spec.interval and self._schedulable(spec):
                self._next_run[(item_id, spec.name)] = now + spec.interval

    # ------------------------------------------------------------------ automated checks
    async def run_all(self, by: str = "manual", include_locked: bool = False) -> None:
        targets = [iid for iid, it in self.items.items() if it.checks
                   and self.states[iid].status != Status.NA
                   and (include_locked or not self.states[iid].locked)]
        await self.log(f"자동 점검 실행: {len(targets)}개 항목 ({by})")
        self._full_runs += 1
        try:
            await asyncio.gather(*(self.run_item(iid, by=by, unlock=include_locked) for iid in targets),
                                 return_exceptions=True)
        finally:
            self._full_runs -= 1
        if not self._full_runs:                              # 겹쳐 요청한 전체 점검은 실행 중인 항목을 건너뛰고 먼저 끝난다
            await self._read_stores()

    async def _read_stores(self) -> None:
        """전체 점검이 끝나면 저장소를 한 번 읽어 저장소별로 드러난 값의 수를 채운다. 읽지 못한 이유는 저장소 상태와 로그에만 남는다."""
        stores = self.stores
        if stores is None or self._stopping or self._backend() is None or not self.device_connected:
            return
        try:
            if stores.watching or stores.status()["state"] == "reading":
                return
            stores.refresh()
            await stores.wait()
            error = stores.status()["error"]
        except Exception as e:  # noqa: BLE001 - 저장소 화면의 오류로 점검이 실패하지 않게 한다
            error = f"{type(e).__name__}: {e}"
        if error and not self._stopping:
            await self.log(f"전체 점검 뒤 저장소 읽기: {error}", "warn", category="stores")

    async def run_item(self, item_id: str, checks: Iterable[CheckSpec] | None = None, by: str = "manual",
                       unlock: bool = False) -> ItemState:
        """항목의 자동 점검을 실행하고 집계한다.

        - 수동 판정 고정(locked) 항목은 unlock=True 일 때만 실행한다 (기본값은 잠금 유지).
        - 실행 도중 점검자가 수동 판정을 입력하면(locked 로 전환) 수동 판정·비고·증적을 유지하고
          자동 결과는 results/auto_summary 에만 반영한다.
        - 잠금 해제 재점검(unlock)에서 실행한 스펙이 전부 skip 이면 교체할 자동 결과가 없으므로 수동 판정·비고·증적을 유지하고
          잠금을 복원한다 (미수행 사유는 results/auto_summary 에만 반영, 갱신 시각·주체·이력 불변, 주기 예약·기기 보류 표시 제거).
        - 점검자 비고(note_manual)는 자동 집계가 덮어쓰지 않는다.
        - 기기 연결 해제 중에는 기기 플러그인 스펙을 보류한다(오류 결과를 쌓지 않음). 전부 보류되면 상태·결과를 그대로 두고
          비고에만 "기기 미연결 대기" 를 표시하며, 재연결 시 보류한 스펙을 다시 실행한다.
        - updated_at/updated_by 는 판정 근거가 바뀔 때만 갱신한다: 항목 상태 변화, 잠금 해제 재점검, 실행한 스펙의 상태·요약이
          이전 결과와 다른 경우. 같은 결과를 반복하는 주기 스펙과 전부 skip 인 실행(타 플랫폼 스펙 공회전 등)은 갱신 시각·주체를
          유지하고 evaluated_at(마지막 실행 시각)만 갱신한다.
        """
        item = self.items[item_id]
        st = self.states[item_id]
        if not item.checks:
            await self.log(f"{item_id}: 자동 점검이 없는 수동 항목 → 실행 대상 아님", "warn", item_id)
            return st
        if item_id in self._running:
            return st
        if st.locked and not unlock:
            return st
        self._running.add(item_id)
        self._before[item_id] = (st.status, st.locked)
        self._rerun.discard(item_id)
        try:
            unlocked = False
            if unlock and st.locked:
                st.locked = False
                unlocked = True
                await self.log(f"{item_id} {item.title}: 수동 판정 고정 해제 후 재점검 ({by})", "info", item_id)
            specs = list(checks) if checks else [s for s in item.checks if self._schedulable(s)] or list(item.checks)      # 다른 플랫폼의 점검은 실행해도 미수행이다
            executed: list[tuple[str, CheckResult]] = []       # (스펙 이름, 결과)
            basis: dict[str, dict[str, Any]] = {}              # 스펙 이름 → 실행을 시작한 시점의 basis (실행 중 입력이 바뀌면 이전 빌드 결과가 된다)
            deferred: list[str] = []
            for spec in specs:
                if self._deferred_now(spec.name):
                    deferred.append(spec.name)
                    continue
                basis[spec.name] = self._basis(spec.name)
                try:
                    app = await self._installed_app(spec.name)
                    res = await self._run_check(item, spec)
                    if app is not None and res is not None:
                        changed = res.status == "pass" and (await self._installed_app(spec.name) or app)["mark"] != app["mark"]
                        basis[spec.name]["device"] = {**app, "changed": changed}
                except asyncio.CancelledError:       # 종료로 중단: 점검중(RUNNING)으로 저장하면 다음 시작에서 미점검이 된다
                    self._restore_verdict(item_id)
                    raise
                if res is None or (self._stopping and spec.name.startswith("hook.")):
                    # 종료 중: 차례를 기다리던 점검은 시작하지 않고, 후킹 점검은 서비스가 먼저 분리되어 '관찰 스크립트 미적용' 이 나오므로
                    # 결과를 버린다. 이전 판정은 유지한다
                    self._restore_verdict(item_id)
                    return st
                executed.append((spec.name, res))
                if spec.interval and self._schedulable(spec):
                    self._next_run[(item_id, spec.name)] = time.monotonic() + spec.interval
            if deferred:
                self._deferred.setdefault(item_id, set()).update(deferred)
                self._device_waiting.add(item_id)
            if not executed:
                # 기기 미연결로 전부 보류: 결과·상태·갱신 시각은 유지하고 비고에만 대기 표시
                if not st.note_manual:
                    st.note = self._waiting_note(st, deferred)
                await self.log(f"{item_id} {item.title}: {DEVICE_WAIT_NOTE} ({', '.join(deferred)})", "info", item_id)
                return st
            prev, was_locked = self._before[item_id]     # 실행 중 초기화했으면 (미점검, 해제)이고 이전 결과도 비어 있다
            unlocked = unlocked and was_locked
            previous = {name: r for name, r in st.results.items() if r.get("status") != RESULT_SKIP or self._runs_here(name)}
            results = {**previous, **{name: self._keep_earlier(item_id, name, previous.get(name), {**r.to_dict(), "basis": basis[name]}) for name, r in executed}}
            self._mark_rows(results)
            fresh = [(name, r) for name, r in executed if r.status != RESULT_SKIP and KEPT_KEY not in results[name]]     # skip 과 이전 결과를 남긴 대기 결과 제외
            status, summary, evidence = self._aggregate(results)
            if deferred:
                summary = f"{summary} | {DEVICE_WAIT_NOTE}: {', '.join(deferred)}"
            st.results = results
            st.auto_summary = summary
            st.evaluated_at = now_iso()                  # 마지막 실행 시각: 결과 변화와 무관하게 실행할 때마다 갱신 (skip 포함)
            if st.locked:
                await self.log(f"{item_id} {item.title}: 자동 점검 완료 전 수동 판정 입력 → 수동 판정 유지 "
                               f"(자동 결과 {STATUS_KO[status.value]}: {_clip(summary, LOCKED_LOG_LIMIT)})", "info", item_id)
                return st
            if unlocked and not fresh:
                # 잠금 해제 재점검인데 새 결과를 낸 스펙이 없음: 교체할 자동 결과가 없으므로 수동 판정·비고·증적을 유지하고 잠금을 복원한다.
                # 미수행 사유는 results/auto_summary 에만 남고 갱신 시각·주체·이력은 바뀌지 않는다. 잠금 항목의 불변 조건(주기 예약 없음,
                # 기기 보류 표시 없음)도 되돌린다: 해제 직후 예약된 주기 스펙과 보류 목록을 제거한다 (잠금 항목은 재연결 시 재실행되지 않음).
                st.status = prev                     # 첫 플러그인 시작 시 표시한 점검중(RUNNING)을 수동 판정 상태로 되돌림
                st.locked = True
                self._clear_schedule(item_id)
                self._deferred.pop(item_id, None)
                self._device_waiting.discard(item_id)
                reasons = "; ".join(f"[{name}] {r.summary}" for name, r in executed)
                await self.log(f"{item_id} {item.title}: 자동 점검 조건 미충족 → 수동 판정 유지 ({_clip(reasons, LOCKED_LOG_LIMIT)})",
                               "info", item_id)
                return st
            st.status, st.evidence = status, evidence
            if not st.note_manual:
                st.note = summary
            # 갱신 시각·주체는 판정 근거가 바뀔 때만: 상태 변화, 잠금 해제 재점검, 새 결과를 낸 스펙의 상태·요약이 이전 결과와
            # 다름. 같은 결과를 반복하는 주기 스펙은 갱신 시각을 유지한다 (대시보드 "갱신" = 판정 근거 변경 시각, 이력도 상태 변화만).
            # 새 결과를 낸 스펙이 없고 상태도 그대로면(타 플랫폼 스펙 공회전 등) 판정 로그도 남기지 않는다
            changed = (status != prev or unlocked
                       or any(_verdict_changed(previous.get(name), r) for name, r in fresh))
            actor = f"auto({by})"
            if changed:
                st.updated_at = now_iso()
                st.updated_by = actor
            if status != prev:
                self._push_history(st, actor, "auto")
            if fresh or status != prev:
                lvl = _LEVEL_BY_STATUS.get(status.value, "info")
                await self.log(f"{item_id} {item.title}: {STATUS_KO[status.value]} - {_clip(summary, VERDICT_LOG_LIMIT)}", lvl,
                               item_id)
        except Exception as e:  # noqa: BLE001
            st.auto_summary = f"점검 실행 오류: {e}"
            st.evaluated_at = now_iso()
            if not st.locked:
                st.status = Status.ERROR
                if not st.note_manual:
                    st.note = st.auto_summary
                st.updated_at = now_iso()
                st.updated_by = f"auto({by})"
            await self.log(f"{item_id}: 점검 실행 오류 {e}", "error", item_id)
        finally:
            self._running.discard(item_id)
            self._shown_running.discard(item_id)
            self._before.pop(item_id, None)
            self._active.discard(item_id)
            await self._publish_item(item_id)
            self.save_state()
            self._run_pending_triggers(item_id)      # 실행 중 들어온 서비스 트리거를 1회 재실행
        return st

    def _restore_verdict(self, item_id: str) -> None:
        """결과를 남기지 않고 끝나는 실행: 상태·잠금을 실행 전으로 되돌린다. 실행 중 입력한 수동 판정과 초기화는 유지한다."""
        st = self.states[item_id]
        if not st.locked:
            st.status, st.locked = self._before[item_id]

    async def _run_check(self, item: CheckItem, spec: CheckSpec) -> CheckResult | None:
        """플러그인 1회 실행 → 결과. 실행 슬롯을 기다리는 사이 종료가 시작됐으면 실행하지 않고 None."""
        try:
            info = get_check(spec.name)
        except KeyError as e:
            return CheckResult(status="error", summary=str(e), check=spec.name)
        key = (item.id, spec.name)
        ctx = CheckContext(target=self.target, item=item, state=self._ctx_state.setdefault(key, {}),
                           adb=self.adb, ios=self.ios, evidence_dir=self.target.evidence_dir,
                           log=functools.partial(self._thread_log, item_id=item.id), hooks=self.hooks, traffic=self.traffic)
        assert self._sem is not None
        st = self.states[item.id]
        timeout = max(1, int(spec.timeout or DEFAULT_CHECK_TIMEOUT))
        async with self._sem:
            if self._stopping:
                return None
            self._active.add(item.id)
            self._active_ctx[item.id] = ctx
            if item.id not in self._shown_running and not st.locked:
                # 첫 플러그인이 실제로 시작된 시점에 한 번 알린다. 이미 판정이 있으면 끝날 때까지 그 판정을 유지하고 running 으로만 표시한다:
                # 상태를 바꾸면 주기 점검이 도는 동안 취약 항목이 목록·건수·보고서에서 빠지고, 그때 강제 종료되면 저장된 판정도 사라진다
                self._shown_running.add(item.id)
                if st.status == Status.PENDING:
                    st.status = Status.RUNNING
                await self._publish_item(item.id)
            try:
                res = await asyncio.wait_for(asyncio.to_thread(info.fn, ctx, dict(spec.params)), timeout=timeout)
            except asyncio.TimeoutError:
                ctx.cancel_event.set()
                await self.log(f"{item.id} [{spec.name}] 플러그인 시간 초과({timeout}s) → 실행 슬롯 해제, 작업 스레드는 "
                               f"협조 중단 요청 후 종료까지 백그라운드 실행", "warn", item.id)
                res = CheckResult(status="error", summary=f"플러그인 시간 초과({timeout}s) → 백엔드 응답·입력 크기 확인",
                                  evidence=[f"timeout={timeout}s (체크리스트 check 정의의 timeout 키로 조정)"])
            except Exception as e:  # noqa: BLE001
                res = CheckResult(status="error", summary=f"플러그인 예외: {e}",
                                  evidence=traceback.format_exc().strip().splitlines()[-4:])
            finally:
                self._active.discard(item.id)
                self._active_ctx.pop(item.id, None)
        if res.status == "pass" and spec.params.get(SUPPORT_KEY) is True:     # 스펙이 이 행을 보조 근거로 지정 (모든 플러그인 공통)
            res.data = {**(res.data or {}), SUPPORT_KEY: True}
        res.check = spec.name
        res.ts = now_iso()
        return res

    @staticmethod
    def _aggregate(results: dict[str, dict[str, Any]]) -> tuple[Status, str, list[str]]:
        active = [r for r in results.values() if r.get("status") != RESULT_SKIP]
        if not active:
            skips = "; ".join(f"[{r.get('check')}]{_row_mark(r)} {r.get('summary', '')}" for r in results.values())
            return Status.PENDING, f"자동 점검 조건 미충족: {skips}"[:400], []
        active.sort(key=lambda r: _ORDER.get(r.get("status"), 9))
        top = active[0]["status"]
        status = {"fail": Status.FAIL, "review": Status.REVIEW, "error": Status.ERROR, "pass": Status.PASS}[top]
        note = "; ".join(f"[{r.get('check')}]{_row_mark(r)} {r.get('summary', '')}" for r in active)
        evidence: list[str] = []
        if status is Status.PASS and not any(is_proof(r) for r in active):     # 확정 근거가 없는 양호는 확인필요 ('발견되지 않음' 은 '없음' 이 아님)
            status = Status.REVIEW
            reason = SUPPORT_NOTE
            old = [r.get("basis") or {} for r in active if not is_support_only(r)]
            if old:                                                             # 확정 근거였으나 다른 앱·이전 기준의 결과
                conflicts = list(dict.fromkeys(b["conflict"] for b in old if b.get("conflict")))
                kept = all(str(r.get(STALE_KEY)).startswith(EARLIER_RUN) for r in active if not is_support_only(r))
                unmarked = all(str(r.get(STALE_KEY)).startswith(BEFORE_MARK) for r in active if not is_support_only(r))
                reason = CONFLICT_NOTE.format("; ".join(conflicts)) if conflicts else KEPT_NOTE if kept else MARK_NOTE if unmarked else \
                    STALE_NOTE + (STALE_SESSION_NOTE if any(b.get("session") for b in old) else "")
            note = f"{reason}; {note}"
            evidence.append(reason)
        for r in active:
            if r.get("quiet"):                                                  # 나온 것이 없는 검색은 판정의 이유(note)일 뿐 근거가 아니다
                continue
            evidence.append(f"[{r.get('check')}]{_row_mark(r)} {r.get('summary', '')} ({r.get('ts', '')})")
            evidence.extend(f"  {line}" for line in r.get("evidence", [])[:40])
        unmet = [f"[{r.get('check')}] {r[KEPT_KEY]}" if r.get(KEPT_KEY) else f"[{r.get('check')}]{_row_mark(r)} {r.get('summary', '')}"
                 for r in results.values() if r.get("status") == RESULT_SKIP or r.get(KEPT_KEY)]
        if unmet:
            note += " | 미수행: " + "; ".join(unmet)
        return status, note, evidence

    # ------------------------------------------------------------------ 결과의 유효 범위
    def _basis(self, name: str) -> dict[str, Any]:
        """지금 실행하는 점검이 무엇을 어떤 기준으로 보는지. 결과 행의 basis 로 저장한다. 기기 점검은 실행한 뒤 설치된 앱의 버전(device)을 더한다."""
        basis = {"rules": RULES_VERSION, "platform": self.target.platform, "package": self.target.package or None, "build": self._build}
        if name in MARK_CHECKS and (marks := known.mark_ids()):
            basis["marks"] = marks
        return basis if is_device_check(name) or name.startswith(("flow.", "net.")) else {**basis, "inputs": self._inputs}

    async def _installed_app(self, name: str) -> dict[str, str] | None:
        """기기·트래픽 점검이 보는 앱의 버전과 설치 표시. 다른 점검이거나 기기 백엔드가 없으면(후킹·트래픽 서비스만 연결된 경우 포함) None."""
        if not (is_device_check(name) or name.startswith("flow.")) or not self.target.package or self._backend() is None or not self.device_connected:
            return None
        app = await asyncio.to_thread(builds.installed_app, self.adb, self.ios, self.target)
        seen, sha = self._owners.get("device"), self._build.get("sha256")
        if app and seen and app["mark"] == seen["mark"] and sha and _changed_key(seen["build"], self._build) and seen.get("not") != sha:
            # 이전 빌드 때와 같은 설치본이라도 기기의 APK 해시가 점검 대상과 같으면 현재 빌드의 것이다 (잘못 지정했던 target.apk 를 바로잡은 경우)
            found = await asyncio.to_thread(builds.installed_sha256, self.adb, self.target)
            if found == sha:
                self._owners["device"] = {"mark": app["mark"], "build": dict(self._build), "firm": False}
            elif found:
                seen["not"] = sha                              # 같은 설치본의 해시를 점검마다 다시 읽지 않는다
        return app

    def _owner(self, kind: str, mark: str, build: dict[str, str]) -> dict[str, str] | None:
        """그대로인 입력(디컴파일한 소스, 기기에 설치된 앱)이 속한 이전 빌드. 이전 빌드의 것이 아니면 None.

        빌드를 바꾸었는데 입력이 이전 빌드를 처음 보았을 때와 같으면 그 입력은 이전 빌드의 것이다. 버전 표기가 같은 개발 빌드는 이렇게만
        구분된다. 빌드가 그대로인 동안 바뀐 입력은 다음 빌드를 먼저 준비한 것일 수 있으므로 어느 빌드에 속하는지 정하지 않는다 (firm).
        """
        seen = self._owners.get(kind)
        moved = seen is None or _same_build(seen["build"], build) is False
        if seen is not None and seen["mark"] == mark:
            if not moved:
                return None
            if seen["firm"]:
                return seen["build"]
        self._owners[kind] = {"mark": mark, "build": dict(build), "firm": moved}
        return None

    def _difference(self, basis: dict[str, Any]) -> tuple[str, str]:
        """행의 basis 가 현재와 다른 사유와 설명 (같으면 빈 문자열). 빌드를 계산하기 전에는 빌드를 비교하지 않는다."""
        if basis.get("platform") and basis["platform"] != self.target.platform:
            return OTHER_PLATFORM, ""
        if basis.get("package") and self.target.package and basis["package"] != self.target.package:
            return OTHER_PACKAGE, ""
        same = _same_build(basis["build"], self._build) if self._build_known else True
        if same is False:
            return OTHER_BUILD, ""
        if basis.get("rules") != RULES_VERSION:
            return OTHER_RULES, ""
        if not same:
            return UNKNOWN_BUILD, ""
        if inputs := basis.get("inputs"):
            return inputs["reason"], inputs["detail"]
        device, version = basis.get("device") or {}, basis["build"].get("version", "")
        if device.get("changed"):
            return OTHER_INSTALL, "점검 도중 기기의 앱 교체"
        if device.get("old"):
            return OTHER_INSTALL, "이전 빌드를 점검한 뒤 기기의 앱을 다시 설치하지 않음"
        if device and version and not device["version"]:
            return UNKNOWN_BUILD, f"기기 앱의 버전 확인 불가, 점검 대상 {version}"
        if device and version and builds.versions_differ(device["version"], version):
            return OTHER_INSTALL, f"기기 앱 {device['version']}, 점검 대상 {version}"
        return "", ""

    def _keep_earlier(self, item_id: str, name: str, previous: dict[str, Any] | None, row: dict[str, Any]) -> dict[str, Any]:
        """새 결과 행 → 저장할 행. 이번 서버 실행에서 판정할 관측을 아직 얻지 못했다는 결과(data.waiting)이면 이전 실행에서 얻은 판정 행을 남기고 대기
        사유를 적는다. 관측 없이 나온 이전 행과 다른 앱·이전 빌드·이전 판정 기준의 행은 남기지 않는다 (행을 남긴 뒤에 드러나면 _mark_rows 가 건너뜀으로
        바꾼다). 이번 실행에서 이미 결과를 낸 점검은 새 결과를 쓴다."""
        data = (previous or {}).get("data") or {}
        observed = not data.get("waiting") and (data.get("events") != 0 or previous["status"] == "fail")     # events: 대기 표시가 없던 형식의 hook.* 미관측 행
        if (row["data"] or {}).get("waiting") and previous and observed and (item_id, name) not in self._judged \
                and previous["status"] in ("fail", "review", "pass") and not str(previous.get(STALE_KEY) or "").startswith(NOT_KEPT):
            return {**previous, KEPT_KEY: row["summary"]}
        self._judged.add((item_id, name))
        return row

    def _mark_rows(self, results: dict[str, dict[str, Any]]) -> list[str]:
        """결과 행의 stale 표시를 현재 기준으로 갱신한다 → 표시가 바뀐 점검 이름.

        후킹·트래픽 점검은 다시 실행해도 이전 빌드에서 모은 세션을 읽을 수 있다. 근거로 쓴 세션이 다른 앱이나 다른 설치본에서 시작됐으면 행의
        basis 를 그 세션의 것으로 바꾼다. 이전 세션을 이어받은(restored_from) 새 세션도 이전 관측이 섞였으므로 같게 다룬다. 이전 서버 실행의 캡처
        세션(carried)을 근거로 쓴 행은 그 세션의 빌드 기록이 없으면 빌드 미확인으로 본다.
        """
        changed: list[str] = []
        marks = set(known.mark_ids())
        for name, row in results.items():
            basis = row.get("basis")
            if not basis:
                continue
            sessions, carried, own = _row_sessions(row), _carried_sessions(row), basis
            for s in carried:
                self._sessions.setdefault(s, {**{k: basis.get(k) for k in ("rules", "platform", "package")}, "build": {}})
            origin = next((s for s in (*sessions, *carried) if s in self._sessions
                           and (_other_app(self._sessions[s], basis) or _other_install(self._sessions[s])
                                or (s in carried and _same_build(self._sessions[s]["build"], basis["build"]) is None))), None)
            if origin:
                basis = row["basis"] = {**self._sessions[origin], "rules": basis.get("rules"), "session": origin}
                self._sessions.update(dict.fromkeys(_basis_sessions(row, origin), basis))
            for s in sessions:
                self._sessions.setdefault(s, own)
            device = basis.get("device") or {}
            if self._build_known and device.get("mark"):                       # 설치된 앱이 어느 빌드의 것인지는 한 번만 정한다
                fits = not builds.versions_differ(device["version"], basis["build"].get("version") or device["version"])
                device["old"] = fits and self._owner("device", device.pop("mark"), basis["build"]) is not None
            old = str(row.get(STALE_KEY) or "")
            why, detail = self._difference(basis)
            if not why and name in MARK_CHECKS and marks - set(basis.get("marks") or ()):
                why = BEFORE_MARK
            if not why and set(basis.get("marks") or ()) - marks and any(known.BY_TESTER in str(line) for line in row.get("evidence") or ()):
                why = BEFORE_UNMARK
            basis.pop("conflict", None)
            if detail:
                basis["conflict"] = detail
            if row.get(KEPT_KEY) and why.startswith(NOT_KEPT):               # 남긴 이전 결과가 다른 빌드 등의 것으로 드러남 → 이번 실행의 대기 결과
                results[name] = {**skipped(str(row[KEPT_KEY]), waiting=True).to_dict(), "check": name, "basis": self._basis(name)}
                changed.append(name)
                continue
            if not why and not self._build_known and old.startswith((OTHER_BUILD, UNKNOWN_BUILD)):
                continue                                   # 빌드를 계산하기 전에는 저장된 빌드 표시를 걷지 않는다
            why = why or (EARLIER_RUN if row.get(KEPT_KEY) else "")
            new = f"{why} {'관측' if basis.get('session') else '결과'}" if why else ""
            if new == old:
                continue
            changed.append(name)
            if new:
                row[STALE_KEY] = new
            else:
                del row[STALE_KEY]
        return changed

    def _stale_items(self, prefix: str = "") -> list[str]:
        """현재 앱·판정 기준의 것이 아닌 결과가 남은 항목 ID (해당없음 항목과 이전 실행 결과 표시 제외). prefix 로 사유를 좁힌다."""
        return [iid for iid, st in self.states.items() if st.status is not Status.NA
                and any(mark.startswith(prefix) and not mark.startswith(EARLIER_RUN) for mark in (str(r.get(STALE_KEY) or "") for r in st.results.values()) if mark)]

    def _reassess(self, by: str, force: Iterable[str] = (), only: set[str] | None = None) -> list[str]:
        """저장된 결과의 유효 범위를 다시 판단하고 표시가 바뀐 항목과 force 항목을 다시 집계한다 → 그 항목 ID. 점검은 실행하지 않는다.

        - 다른 앱의 결과가 된 행은 플러그인 누적 상태(logcat 누적 수치 등)도 비운다: 다음 실행이 이전 앱의 관측을 이어서 세지 않게 한다.
        - 수동 판정 고정 항목은 상태·비고·증적을 유지하고 auto_summary 만 갱신한다.
        - only: 이 항목만 다시 판단한다 (None 이면 전체).
        """
        touched: list[str] = []
        forced = set(force)
        for iid, st in self.states.items():
            if only is not None and iid not in only:
                continue
            changed = self._mark_rows(st.results)
            for name in changed:
                if str(st.results[name].get(STALE_KEY) or "").startswith((OTHER_PLATFORM, OTHER_PACKAGE, OTHER_BUILD)):
                    self._ctx_state.pop((iid, name), None)
            if not (changed or iid in forced) or st.status is Status.NA:
                continue
            touched.append(iid)
            status, summary, evidence = self._aggregate(st.results)
            st.auto_summary = summary
            before = self._before.get(iid)
            if st.locked or (before is not None and before[1]):       # 수동 판정 고정, 또는 잠금 해제 재점검 중 (중단되면 수동 판정으로 되돌린다)
                continue
            st.evidence = evidence
            if not st.note_manual:
                waiting = [s.name for s in self.items[iid].checks if self._deferred_now(s.name)] if iid in self._device_waiting else []
                st.note = self._waiting_note(st, waiting) if waiting else summary
            prev = before[0] if before is not None else st.status
            if before is not None:
                self._before[iid] = (status, False)
            if status == prev:
                continue
            running, st.status = st.status is Status.RUNNING, status
            st.updated_at, st.updated_by = now_iso(), f"auto({by})"
            self._push_history(st, st.updated_by, "auto")
            if running:                                    # 실행이 끝나면 새 결과로 다시 집계한다
                st.status = Status.RUNNING
        return touched

    # ------------------------------------------------------------------ scheduler
    def _schedulable(self, spec: CheckSpec) -> bool:
        """플러그인의 platforms 가 대상 플랫폼을 포함할 때만 주기 예약 (타 플랫폼 스펙의 공회전 방지)."""
        return self._runs_here(spec.name)

    def _runs_here(self, name: str) -> bool:
        info = REGISTRY.get(name)
        return info is None or self.target.platform in info.platforms

    def _seed_schedule(self) -> None:
        now = time.monotonic()
        for item in self.items.values():
            for spec in item.checks:
                if spec.interval and self._schedulable(spec):
                    self._next_run.setdefault((item.id, spec.name), now + spec.interval)

    async def _scheduler_loop(self) -> None:
        self._seed_schedule()
        while not self._stopping:
            await asyncio.sleep(1)
            if self._stopping:                       # 기다리는 사이 종료 시작: 이미 종료된 후킹 서비스로 새 점검을 하지 않는다
                break
            now = time.monotonic()
            for item in self.items.values():
                st = self.states[item.id]
                if st.locked or item.id in self._running or st.status == Status.NA:
                    continue
                if item.id in self._rerun:
                    self._rerun.discard(item.id)
                    if item.checks:
                        self._spawn(self.run_item(item.id, by="reset"))
                        continue
                due = [spec for spec in item.checks
                       if spec.interval and self._schedulable(spec)
                       and self._next_run.get((item.id, spec.name), 0) <= now]
                due = [spec for spec in due if not self._deferred_now(spec.name)]   # 보류 스펙은 재연결·도달 시 즉시 만기 상태로 실행
                if due:
                    for spec in due:
                        self._next_run[(item.id, spec.name)] = now + spec.interval
                    self._spawn(self.run_item(item.id, checks=due, by="scheduler", unlock=False))

    # ------------------------------------------------------------------ device monitor
    @staticmethod
    def _probe_device(backend: Any) -> tuple[bool, str]:
        try:
            ok, why = backend.available()
        except Exception as e:  # noqa: BLE001 - 백엔드 가용성 확인 자체의 오류
            return False, f"가용성 확인 오류: {type(e).__name__}: {e}"
        return bool(ok), str(why)

    async def _device_monitor_loop(self) -> None:
        backend = self._backend()
        first = True
        while not self._stopping:
            ok, why = await asyncio.to_thread(self._probe_device, backend)
            if self._stopping:
                break
            await self._set_device(ok, why)
            if first and ok and self._environment is None:
                self._spawn_environment()       # 시뮬레이션 등 상태 변화 없이 시작한 경우의 점검 환경 수집
            first = False
            if self._device_ready is not None:
                self._device_ready.set()
            await asyncio.sleep(self.device_poll)

    def _spawn_environment(self) -> None:
        if self._env_task is None or self._env_task.done():
            self._env_task = self._spawn(self._collect_environment())

    async def _set_device(self, connected: bool, why: str) -> None:
        """기기 연결 상태 반영. 변화(첫 확인 포함) 시 로그·device 이벤트를 발행하고 보류/복구 처리를 수행한다."""
        if self._device_known and connected == self._device.get("connected"):
            return
        self._device_known = True
        detail = self.backend_description() if connected else (why or "사유 불명")
        self._device = {"connected": connected, "detail": detail, "since": now_iso()}
        if connected:
            await self.log(f"기기 연결됨: {detail}", "ok")
        else:
            await self.log(f"기기 연결 해제: {detail}", "warn")
        await self._publish_device()
        if connected:
            await self._on_device_connected()
        else:
            await self._on_device_disconnected()
        await self._notify_services_device(connected)

    def _waiting_note(self, st: ItemState, names: Iterable[str]) -> str:
        names = [n for n in names if n]
        tail = f"{DEVICE_WAIT_NOTE}: {', '.join(names)}" if names else DEVICE_WAIT_NOTE
        base = (st.auto_summary or "").strip()
        # 보류 실행이 남긴 이전 대기 꼬리(… | 기기 미연결 대기: …)는 현재 보류 목록으로 바꾼다 (꼬리 중복 방지)
        marker = f" | {DEVICE_WAIT_NOTE}"
        if marker in base:
            base = base.split(marker, 1)[0].strip()
        return f"{base} | {tail}" if base else tail

    async def _on_device_disconnected(self) -> None:
        for item in self.items.values():
            st = self.states[item.id]
            if st.locked or st.status == Status.NA:
                continue
            names = [s.name for s in item.checks if self._deferred_now(s.name)]   # 도달 가능한 후킹 행은 대기 표시 대상이 아님
            if not names:
                continue
            self._device_waiting.add(item.id)
            if not st.note_manual:
                st.note = self._waiting_note(st, names)
            await self._publish_item(item.id)

    async def _on_device_connected(self) -> None:
        waiting = sorted(self._device_waiting)
        self._device_waiting.clear()
        for iid in waiting:
            st = self.states[iid]
            if not st.note_manual:
                st.note = st.auto_summary
            await self._publish_item(iid)
        deferred, self._deferred = self._deferred, {}
        for iid, names in deferred.items():
            item = self.items.get(iid)
            st = self.states.get(iid)
            if item is None or st is None or st.locked or st.status == Status.NA or iid in self._running:
                continue
            specs = [s for s in item.checks if s.name in names]
            if specs:
                self._spawn(self.run_item(iid, checks=specs, by="device"))
        self._spawn_environment()

    # ------------------------------------------------------------------ environment / artifact
    async def _collect_environment(self) -> None:
        """시작·재연결 시 device_info 플러그인을 항목과 무관하게 1회 실행해 점검 환경(기기·OS·앱 프로세스)을 기록한다."""
        name = ENVIRONMENT_CHECKS.get(self.target.platform)
        info = REGISTRY.get(name or "")
        if info is None or self._backend() is None:
            return
        item = CheckItem(id=ENVIRONMENT_ITEM_ID, group="", title="점검 환경", platform=[self.target.platform])
        ctx = CheckContext(target=self.target, item=item, state={}, adb=self.adb, ios=self.ios,
                           evidence_dir=self.target.evidence_dir, log=functools.partial(self._thread_log, item_id=None),
                           hooks=self.hooks, traffic=self.traffic)
        try:
            res = await asyncio.wait_for(asyncio.to_thread(info.fn, ctx, {}), timeout=DEFAULT_CHECK_TIMEOUT)
        except asyncio.TimeoutError:
            ctx.cancel_event.set()
            res = CheckResult(status="error", summary=f"플러그인 시간 초과({DEFAULT_CHECK_TIMEOUT}s) → 기기 응답 확인")
        except Exception as e:  # noqa: BLE001
            res = CheckResult(status="error", summary=f"플러그인 예외: {e}")
        env: dict[str, Any] = {}
        for k, v in (res.data or {}).items():
            try:
                env[str(k)] = _json_copy(v)
            except (TypeError, ValueError):
                continue
        env.update({"check": name, "status": res.status, "summary": res.summary, "evidence": list(res.evidence),
                    "backend": self.backend_description(), "ts": now_iso()})
        self._environment = env
        level = "warn" if res.status == "error" else "info"
        await self.log(f"점검 환경 기록: [{name}] {_clip(res.summary, VERDICT_LOG_LIMIT)}", level)
        await self._publish_device(environment=env)

    def _read_artifact(self) -> tuple[dict[str, Any] | None, dict[str, str], dict[str, Any], str]:
        art = compute_artifact(self.target)
        differs, detail = builds.input_conflict(self.target)
        inputs = {} if differs is False else {"reason": OTHER_INPUT if differs else UNKNOWN_BUILD, "detail": detail}
        return art, build_identity(self.target, art), inputs, builds.source_mark(self.target.source_dir)

    async def _artifact_task(self) -> None:
        """아티팩트 정보를 계산하고 빌드가 바뀌었으면 저장된 결과의 유효 범위를 다시 판단한다 (시작 시 1회, 이후 입력 파일이 바뀔 때마다)."""
        async with self._artifact_lock:
            try:
                art, build, inputs, mark = await asyncio.to_thread(self._read_artifact)
            except Exception as e:  # noqa: BLE001
                await self.log(f"아티팩트 정보 수집 실패: {e}", "warn")
                art, build, inputs, mark = None, {}, {}, ""
            if mark and build.get("sha256") and not inputs and self._owner("source", mark, build):
                inputs = {"reason": OTHER_INPUT, "detail": "source_dir 가 이전 빌드의 디컴파일 결과 그대로"}
            first, old = not self._build_known, self._build
            self._artifact = art
            if inputs and (first or inputs != self._inputs):
                await self.log(f"점검 입력의 빌드 불일치 또는 미확인: {inputs['detail']} → 정적 점검의 미발견을 양호 근거에서 제외, 같은 빌드로 맞춘 뒤 재점검", "warn")
            if first:
                sha = (self._saved_artifact or {}).get("sha256")
                old = {"sha256": str(sha)} if sha else {}
                self._build.update(build)
                self._inputs.update(inputs)
                self._build_known = True
            elif build != old or inputs != self._inputs:
                self._build = build if build != old else old
                self._inputs = inputs
            else:
                return
            touched = self._reassess("build")
            if art:
                await self.log(f"아티팩트 기록: {art.get('name')} sha256 {(art.get('sha256') or '')[:12] or '-'} 버전 {art.get('version') or '-'} "
                               f"({art.get('version_source') or '버전 출처 없음'})")
            earlier = self._stale_items(OTHER_BUILD)
            if first and earlier and not _changed_key(old, build):      # 상태 파일의 아티팩트 기록으로 알 수 없으면 결과 행에 남은 빌드와 비교한다
                old = next(r["basis"]["build"] for r in self.states[earlier[0]].results.values()
                           if str(r.get(STALE_KEY) or "").startswith(OTHER_BUILD))
            key = _changed_key(old, build)
            if key:
                was, now = (v[:12] if key == "sha256" else v for v in (old[key], build[key]))
                scope = f"이전 빌드 결과가 남은 항목 {len(earlier)}건은 재점검 전까지 양호 근거에서 제외, " if earlier else ""
                await self.log(f"아티팩트 변경 감지: {'sha256' if key == 'sha256' else '버전'} {was} → {now} ({scope}전체 재점검 필요)", "warn")
            unknown = self._stale_items(UNKNOWN_BUILD)
            if unknown:
                await self.log(f"저장된 결과의 빌드 확인 불가 (항목 {len(unknown)}건) → 재점검 전까지 양호 근거에서 제외, target 의 "
                               f"apk·manifest·ipa·app_dir 경로 확인", "warn")
            if first and self._restored and "sha256" not in build:
                scope = "버전이 바뀐 경우에만 앱 교체 감지" if build else "앱 교체 자동 감지 불가"
                await self.log(f"아티팩트 해시 없음 → {scope}, 새 빌드로 바꾼 뒤에는 항목을 미점검으로 초기화하고 재점검", "info" if build else "warn")
            for iid in touched:
                await self._publish_item(iid)
            if art or touched:
                self.save_state()

    # ------------------------------------------------------------------ input watch
    def _watch_targets(self) -> tuple[list[Path], list[Path]]:
        files: list[Path] = []
        dirs: list[Path] = []
        for attr in ("manifest", "apk", "ipa"):
            v = getattr(self.target, attr, None)
            if v and Path(v).is_file():
                files.append(Path(v).resolve())
        for attr in ("source_dir", "app_dir"):
            v = getattr(self.target, attr, None)
            if v and Path(v).is_dir():
                dirs.append(Path(v).resolve())
        scripts_dir = self._hooks_scripts_dir()          # 저장 후킹 스크립트 디렉터리 (변경은 후킹 서비스 재검사로 전달)
        if scripts_dir is not None and scripts_dir.is_dir() and scripts_dir not in dirs:
            dirs.append(scripts_dir)
        return files, dirs

    @staticmethod
    def _is_input_path(path: str, files: list[Path], dirs: list[Path]) -> bool:
        p = Path(path)
        if p in files:
            return True
        return any(d == p or d in p.parents for d in dirs)

    @staticmethod
    def _input_signature(files: list[Path], dirs: list[Path]) -> dict[str, tuple]:
        sig: dict[str, tuple] = {}
        for f in files:
            try:
                st = f.stat()
                sig[str(f)] = (True, st.st_mtime_ns, st.st_size)
            except OSError:
                sig[str(f)] = (False, 0, 0)
        for d in dirs:
            try:
                sig[str(d)] = (True, d.stat().st_mtime_ns, 0)
            except OSError:
                sig[str(d)] = (False, 0, 0)
        return sig

    async def _input_watch_loop(self) -> None:
        files, dirs = self._watch_targets()
        if not files and not dirs:
            self._watch_mode = "none"
            return
        wf = _load_watchfiles()
        if wf is not None:
            self._watch_mode = "watchfiles"
            try:
                await self._watch_with_watchfiles(wf, files, dirs)
                return
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - inotify 한도 초과 등
                if self._stopping:
                    return
                await self.log(f"입력 감시(watchfiles) 실패 ({type(e).__name__}: {e}) → mtime 폴링으로 전환", "warn")
        self._watch_mode = "poll"
        await self._watch_by_polling(files, dirs)

    async def _watch_with_watchfiles(self, wf: Any, files: list[Path], dirs: list[Path]) -> None:
        roots = sorted({str(f.parent) for f in files} | {str(d) for d in dirs})
        self._watch_stop = asyncio.Event()
        async for changes in wf.awatch(*roots, stop_event=self._watch_stop, debounce=400, step=50, rust_timeout=1000):
            if self._stopping:
                break
            for _change, path in changes:
                if self._is_input_path(path, files, dirs):
                    self._note_input_change(path)

    async def _watch_by_polling(self, files: list[Path], dirs: list[Path]) -> None:
        sig = self._input_signature(files, dirs)
        while not self._stopping:
            await asyncio.sleep(self.watch_poll_interval)
            new = await asyncio.to_thread(self._input_signature, files, dirs)
            changed = [p for p, v in new.items() if sig.get(p) != v]
            sig = new
            for p in changed:
                self._note_input_change(p)

    def _note_input_change(self, path: str) -> None:
        if path not in self._pending_inputs:
            self._pending_inputs.append(path)
        self._last_input_change = time.monotonic()
        if self._debounce_task is None or self._debounce_task.done():
            self._debounce_task = self._spawn(self._input_debounce())

    async def _input_debounce(self) -> None:
        while self._pending_inputs and not self._stopping:         # 처리하는 사이(해시 계산 등) 들어온 변경은 이어서 처리한다
            await asyncio.sleep(self.input_debounce)
            if time.monotonic() - self._last_input_change >= self.input_debounce - 0.05:
                await self._apply_input_changes()

    async def _apply_input_changes(self) -> None:
        if self._stopping:
            return
        paths, self._pending_inputs = list(self._pending_inputs), []
        script_paths = [p for p in paths if self._under_scripts_dir(p)]
        if script_paths:
            # 후킹 스크립트 변경은 정적 점검 재실행이 아니라 후킹 서비스의 재검사(rescan·lint·stale 표시)로 전달한다
            handler = getattr(self.hooks, "on_scripts_changed", None) if self.hooks is not None else None
            if callable(handler):
                try:
                    handler(script_paths)
                except Exception as e:  # noqa: BLE001
                    await self.log(f"후킹 스크립트 변경 전달 오류: {type(e).__name__}: {e}", "warn", category="hook")
        inputs = [p for p in paths if p not in script_paths]
        if inputs:
            await self._artifact_task()        # 새 결과가 새 빌드의 것으로 기록되도록 정적 점검보다 먼저 계산한다
        await self._rerun_static(inputs)

    def _static_specs(self, item: CheckItem) -> list[CheckSpec]:
        return [s for s in item.checks if not s.interval and not is_device_check(s.name)]

    async def _rerun_static(self, paths: list[str]) -> None:
        if not paths:
            return
        shown = paths[0] + (f" 외 {len(paths) - 1}건" if len(paths) > 1 else "")
        await self.log(f"입력 변경 감지: {shown} → 정적 점검 재실행", "info")
        for item in self.items.values():
            st = self.states[item.id]
            if st.locked or st.status == Status.NA:
                continue
            specs = self._static_specs(item)
            if not specs:
                continue
            if item.id in self._running:
                self._rerun.add(item.id)          # 실행 중인 항목은 완료 후 전체 재실행
                continue
            self._spawn(self.run_item(item.id, checks=specs, by="watch"))

    # ------------------------------------------------------------------ persistence
    def _plugin_state_dump(self) -> dict[str, dict[str, Any]]:
        """_ctx_state 중 JSON 직렬화 가능한 값만 {item: {check: state}} 로 추린다 (스레드가 수정 중이면 그 항목은 생략)."""
        out: dict[str, dict[str, Any]] = {}
        for (iid, name), state in list(self._ctx_state.items()):
            if iid not in self.states or not isinstance(state, dict) or not state:
                continue
            clean: dict[str, Any] = {}
            try:
                for k, v in list(state.items()):
                    try:
                        clean[str(k)] = _json_copy(v)
                    except (TypeError, ValueError):
                        continue
            except RuntimeError:
                continue
            if clean:
                out.setdefault(iid, {})[name] = clean
        return out

    def save_state(self) -> str:
        """상태 파일 저장(tmp 작성 후 교체) → 실패 사유 (성공이면 빈 문자열). OSError 는 3회 재시도 후 경고 로그로 남기고 예외를 전파하지 않는다.
        교체에 실패하면 이전 파일이 그대로 남는다. 경고는 실패가 이어지는 동안 한 번만 남긴다. 읽지 못했거나 아직 적용하지 않은 상태 파일에는 쓰지 않는다."""
        if not self.state_path or self._state_error or self._saved is not None:
            return ""
        art = self._artifact if self._build_known else self._saved_artifact      # 해시 계산 전의 저장이 이전 기록을 지우지 않게 한다
        data = {"saved_at": now_iso(), "project": self.project_name, "checklist": self.checklist.name,
                "target": self.target.to_dict(),
                "items": {**self._other_items, **{iid: st.to_dict() for iid, st in self.states.items()}},
                "plugin_state": self._plugin_state_dump(),
                "artifact": {k: art.get(k) for k in ("path", "sha256", "version")} if art else None, "inputs": self._owners,
                "sessions": dict(list(self._sessions.items())[-SESSION_BASIS_LIMIT:])}
        try:
            text = json.dumps(data, ensure_ascii=False, indent=1, default=_json_default)
        except (TypeError, ValueError) as e:
            self._warn_unsaved("content", f"상태 파일 직렬화 실패 ({e}) → 이번 저장 생략")
            return str(e)
        last = OSError()
        for attempt in range(1, SAVE_RETRIES + 1):
            try:
                self.state_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.state_path.with_name(f"{self.state_path.name}.tmp")
                tmp.write_text(text, encoding="utf-8", errors="replace")      # 짝 없는 서로게이트가 섞인 증적 때문에 저장이 막히지 않게 한다
                tmp.replace(self.state_path)
                if self._save_failing:
                    self._save_failing = ""
                    self._log_soon("상태 파일 저장 재개 → 저장하지 못한 판정까지 기록", "info")
                return ""
            except OSError as e:
                last = e
                if attempt < SAVE_RETRIES:
                    time.sleep(SAVE_RETRY_DELAY)
        why = savefile.reason(last, self.state_path)
        self._warn_unsaved("file", f"상태 파일 저장 실패 ({why}) → {SAVE_RETRIES}회 재시도 후 보류, 다음 저장 시점에 재시도 "
                                   f"(파일 잠금·권한 확인: {self.state_path})")
        return why

    def _warn_unsaved(self, kind: str, msg: str) -> None:
        """저장 실패 경고. 점검 결과마다 저장하므로 같은 실패가 이어지면 처음 한 번만 남기고, 종료 중의 실패는 stop() 이 알린다."""
        if self._save_failing != kind and not self._stopping:
            self._log_soon(msg, "warn")
        self._save_failing = kind

    def read_state(self) -> list[str]:
        """상태 파일을 읽고 해석만 한다 (적용은 load_state) → 복원하지 못한 판정의 안내. serve·start 가 서버와 TUI 를 띄우기 전에 불러 단말에도 알린다.

        읽지 못한 파일이나 사본을 남기지 못한 파일에 다음 저장이 덮어쓰면 점검자가 입력한 판정과 비고가 사라진다 → StateFileError 로 시작을 중단한다.
        해석하지 못한 파일과 항목은 원본의 사본을 남기고(_keep_copy) 미점검으로 시작한다."""
        self._saved, self._state_error, self._state_read, self._other_items = None, "", True, {}
        if not self.state_path:
            return []
        try:
            raw = savefile.retry_io(self.state_path.read_bytes)
        except FileNotFoundError:
            return []
        except OSError as e:
            raise self._refusal("상태 파일을 읽지 못함", e) from e
        states: dict[str, ItemState] = {}
        failed: dict[str, str] = {}
        try:
            data = json.loads(raw)
            items = data.get("items") if isinstance(data, dict) else None
            lost = "" if isinstance(items, dict) else "상태 파일에 항목 목록(items) 없음 → 저장된 판정 없이 시작"
        except (ValueError, RecursionError) as e:
            data, items, lost = None, None, f"상태 파일 해석 실패 ({e}) → 저장된 판정 없이 시작"
        for iid, d in ({} if lost else items).items():
            if iid not in self.states:
                self._other_items[iid] = d
                continue
            try:
                states[iid] = ItemState.from_dict(d)
            except (ValueError, TypeError, KeyError, AttributeError) as e:
                failed[iid] = f"{iid} ({e})"
        if failed:
            shown = ", ".join(list(failed.values())[:5]) + (f" 외 {len(failed) - 5}건" if len(failed) > 5 else "")
            lost = f"상태 파일 항목 복원 실패 {len(failed)}건 → 해당 항목은 미점검으로 시작: {shown}"
        notes: list[str] = []
        if lost:
            try:
                kept = savefile.retry_io(lambda: self._keep_copy(raw))
            except OSError as e:
                raise self._refusal("상태 파일이 손상되었고 사본을 만들지 못함", e, "폴더의 쓰기 권한과 디스크 공간 확인 후 다시 시작") from e
            notes = [f"{lost} (손상된 원본의 사본: {kept})"]
        if isinstance(items, dict):
            self._saved = (data, states, set(failed))
        self._startup_notes += [(note, "warn") for note in notes]
        if self._other_items:
            self._startup_notes.append((f"현재 체크리스트에 없는 항목의 판정 {len(self._other_items)}건 → 상태 파일에 그대로 보관", "info"))
        return notes

    def _refusal(self, what: str, e: OSError, todo: str = savefile.CLOSE_AND_RESTART) -> StateFileError:
        refused = savefile.refusal(what, self.state_path, e, todo)
        self._state_error, self._state_read = str(refused), False
        return refused

    def _keep_copy(self, raw: bytes) -> Path:
        """손상된 상태 파일의 사본 (savefile.keep_copy) → 사본 경로. <상태 파일>.bak 은 가장 최근 사본과 같은 내용으로 둔다: 후킹 세션 정리가 이 이름의
        파일 시각까지 시작한 세션을 남긴다 (HookService._linked_sessions)."""
        latest = self.state_path.with_name(f"{self.state_path.name}.bak")
        if latest.is_file():
            savefile.keep_copy(self.state_path, latest.read_bytes(), latest.stat().st_mtime)    # 시각이 없는 이름으로만 남은 이전 사본
        kept = savefile.keep_copy(self.state_path, raw)
        latest.write_bytes(raw)
        return kept

    def load_state(self) -> None:
        """상태 파일 복원 (read_state 로 읽은 내용을 적용하며, 먼저 읽지 않았으면 여기서 읽는다).

        plugin_state(플러그인 누적 상태) 와 artifact(이전 산출물 해시) 도 함께 복원한다. 복원한 결과 가운데 다른 앱·플랫폼 또는 이전 판정 기준의
        것은 표시하고 다시 집계한다. 빌드 비교는 아티팩트 해시를 계산한 뒤 _artifact_task 가 맡는다.
        """
        if not self._state_read:
            self.read_state()
        saved, self._saved, self._state_read = self._saved, None, False
        if saved is None:
            return
        data, states, failed_ids = saved
        for iid, st in states.items():
            if st.status == Status.RUNNING:
                st.status = Status.PENDING
            self.states[iid] = st
        plugin_state = data.get("plugin_state")
        if isinstance(plugin_state, dict):
            for iid, checks in plugin_state.items():
                if iid not in self.states or iid in failed_ids or not isinstance(checks, dict):
                    continue
                for name, state in checks.items():
                    if isinstance(state, dict) and state:
                        self._ctx_state[(str(iid), str(name))] = dict(state)
        art = data.get("artifact")
        if isinstance(art, dict):
            self._saved_artifact = art
        owners = data.get("inputs")
        self._owners = {k: v for k, v in owners.items() if isinstance(v, dict) and _texts(v.get("build")) and {"mark", "firm"} <= v.keys()} \
            if isinstance(owners, dict) else {}
        self._restore_results(data)
        if self._ctx_state:
            self._startup_notes.append((f"플러그인 누적 상태 복원: {len(self._ctx_state)}건 (logcat 커서·누적 탐지 수 등 이어서 집계)", "info"))

    def _restore_results(self, data: dict[str, Any]) -> None:
        """복원한 결과 행의 basis 를 채우고(이전 형식에는 없으므로 상태 파일의 대상·아티팩트로 추정, 규칙 버전 0) 유효 범위를 판단한다."""
        target = data["target"] if isinstance(data.get("target"), dict) else {}
        sha = (self._saved_artifact or {}).get("sha256")
        legacy = {"rules": 0, "platform": target.get("platform"), "package": target.get("package"),
                  "build": {"sha256": str(sha)} if sha else {}}
        rows: list[dict[str, Any]] = []
        for iid, st in self.states.items():
            st.results = {n: r for n, r in st.results.items() if isinstance(r, dict) and r.get("status") in (*_ORDER, RESULT_SKIP)}
            for name, row in st.results.items():
                if not _valid_basis(row.get("basis")):
                    row["basis"] = dict(legacy)
                row["data"] = row["data"] if isinstance(row.get("data"), dict) else {}
                row["evidence"] = row["evidence"] if isinstance(row.get("evidence"), list) else []
                if row["status"] == "pass" and any(s.name == name and s.params.get(SUPPORT_KEY) is True for s in self.items[iid].checks):
                    row["data"][SUPPORT_KEY] = True                         # 체크리스트에서 나중에 보조 근거로 지정한 행
                rows.append(row)
        self._restored = bool(rows)
        # 세션의 basis 는 그 세션을 가장 먼저 읽은 행의 것. 이전 관측을 다시 읽은 행(session 있음)은 이미 원래 basis 를 담고 있으므로 우선한다
        for row in sorted(rows, key=lambda r: (not r["basis"].get("session"), str(r.get("ts") or ""))):
            for sid in _basis_sessions(row, row["basis"].get("session")):
                self._sessions.setdefault(sid, row["basis"])
        saved = data.get("sessions")
        if isinstance(saved, dict):                                          # 행이 바뀌거나 초기화되어 결과에 남지 않은 세션
            self._sessions = {**{sid: basis for sid, basis in saved.items() if _valid_basis(basis)}, **self._sessions}
        force: list[str] = []
        for iid, st in self.states.items():
            applicable = self.target.platform in self.items[iid].platform
            if st.locked:
                continue
            if applicable and st.status is Status.NA:                        # 다른 플랫폼에서 해당 없음이던 항목
                st.status, st.auto_summary = Status.PENDING, ""
                st.note = st.note if st.note_manual else ""
                force += [iid] if st.results else []
            elif not applicable and st.results and all(r["basis"].get("platform") not in (None, self.target.platform)
                                                       for r in st.results.values()):
                st.status, st.evidence = Status.PENDING, []                  # 다른 플랫폼에서 점검한 항목 → _apply_platform_na 가 해당 없음으로 표시
            elif st.status is Status.PASS and st.results:
                force.append(iid)                                            # 저장된 양호는 현재 집계 규칙으로 다시 확인
        self._apply_platform_na()
        self._reassess("restore", force)
        stale = self._stale_items()
        if stale:
            locked = sum(self.states[iid].locked for iid in stale)
            self._startup_notes.append((f"저장된 결과 중 현재 앱·판정 기준의 것이 아닌 결과가 남은 항목 {len(stale)}건 → 재점검 전까지 양호 근거에서 제외"
                                        + (f" (수동 판정 고정 {locked}건은 판정 유지)" if locked else ""), "warn"))
