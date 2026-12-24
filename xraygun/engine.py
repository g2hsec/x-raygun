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
- 서비스(hooks=, traffic=): Frida 후킹 서비스와 프록시 트래픽 서비스는 Engine 생성 시 주입되는 선택 객체다. start() 가 서비스별
  run(bridge) 작업을 띄우고 stop() 이 stop() 을 8초 상한으로 기다린 뒤 작업을 취소한다. 서비스는 EngineBridge 를 통해 로그·이벤트
  발행·항목 재점검(trigger_checks)·후킹 도달성 변경(hooks_reachable_changed)을 요청한다. hook.* 스펙은 기기 백엔드가 끊겨도
  후킹 서비스가 도달 가능(reachable)하면 실행한다(_deferred_now). snapshot() 의 hooks/traffic 키는 서비스 status() 전체,
  engine_info()(GET /api/device 의 engine, snapshot 의 engine) 의 hooks/traffic 키는 §6.6 요약(_hooks_summary/_traffic_summary)이다.
- 수동 지정 증적(pin_evidence): 점검자가 플로우·후킹 이벤트를 항목에 연결한 목록은 ItemState.pinned 에 보관되며 자동 집계·초기화가
  건드리지 않는다.
"""
from __future__ import annotations

import asyncio
import functools
import hashlib
import inspect
import json
import plistlib
import shutil
import time
import traceback
import xml.etree.ElementTree as ET
import zipfile
from collections import deque
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterable
from urllib.parse import quote

from .checklist import Checklist
from .checks import CheckContext, get_check, make_adb, make_ios
from .checks.base import REGISTRY, is_device_check
from .standards import referenced_standards
from .models import (DEFAULT_CHECK_TIMEOUT, PINNED_KINDS, PINNED_LIMIT, RESULT_SKIP, STATUS_KO, CheckItem, CheckResult,
                     CheckSpec, ItemState, Status, Target, now_iso)

_ORDER = {"fail": 0, "review": 1, "error": 2, "pass": 3}
_LEVEL_BY_STATUS = {"fail": "fail", "review": "warn", "error": "error", "pass": "ok", "pending": "info",
                    "running": "info", "na": "info"}
VERDICT_LOG_LIMIT = 160      # 항목 판정 로그에 싣는 요약 길이 상한
LOCKED_LOG_LIMIT = 120       # 수동 판정 유지 안내에 병기하는 자동 결과 요약 길이 상한
ELLIPSIS = "…"          # … : 로그 요약이 잘렸음을 표시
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
    이전 결과가 없으면 변화다."""
    return not isinstance(prev, dict) or prev.get("status") != res.status or prev.get("summary") != res.summary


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
    """플로우(사전 또는 Flow 객체)의 한 줄 라벨: 'GET https://host/path → 200' / 'tls_failed host:443 → 오류 문구'. 값은 저장 시 이미 마스킹됨."""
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
    """후킹 이벤트(사전 또는 HookEvent)의 한 줄 라벨: '[script] api(args) → ret' / '[script] 판정 요약'. 값은 수집 시 이미 마스킹됨."""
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


def _manifest_version(manifest: str | None) -> dict[str, Any]:
    """디코딩된 AndroidManifest.xml 의 android:versionName / versionCode (없거나 해석 불가면 빈 사전)."""
    if not manifest:
        return {}
    p = Path(manifest)
    if not p.is_file():
        return {}
    try:
        root = ET.parse(str(p)).getroot()
    except (ET.ParseError, OSError):
        return {}
    ns = "{http://schemas.android.com/apk/res/android}"
    out: dict[str, Any] = {}
    name = root.get(f"{ns}versionName")
    code = root.get(f"{ns}versionCode")
    if name:
        out["version"] = str(name)
    if code and str(code).lstrip("-").isdigit():
        out["version_code"] = int(code)
    pkg = root.get("package")
    if pkg:
        out["manifest_package"] = str(pkg)
    if out:
        out["version_source"] = "manifest"
    return out


def _plist_version(path: Path) -> dict[str, Any]:
    """IPA(zip) 의 Payload/*.app/Info.plist 또는 .app 디렉터리의 Info.plist 에서 번들 버전·ID."""
    data: bytes | None = None
    try:
        if path.is_dir():
            plist = path / "Info.plist"
            if plist.is_file():
                data = plist.read_bytes()
        elif path.is_file() and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                names = [n for n in zf.namelist()
                         if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2]
                if names:
                    data = zf.read(sorted(names)[0])
    except (OSError, zipfile.BadZipFile):
        return {}
    if not data:
        return {}
    try:
        info = plistlib.loads(data)
    except Exception:  # noqa: BLE001 - 손상된 plist
        return {}
    if not isinstance(info, dict):
        return {}
    out: dict[str, Any] = {}
    if info.get("CFBundleShortVersionString"):
        out["version"] = str(info["CFBundleShortVersionString"])
    if info.get("CFBundleVersion"):
        out["version_code"] = str(info["CFBundleVersion"])
    if info.get("CFBundleIdentifier"):
        out["bundle_id"] = str(info["CFBundleIdentifier"])
    if out:
        out["version_source"] = "Info.plist"
    return out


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

    버전은 비용이 낮은 입력(디코딩된 매니페스트, IPA/.app 의 Info.plist)에서 읽고, 없으면 `xraygun pull` 이 남긴
    <evidence_dir>/artifact.json 을 참조한다(해시 또는 경로가 일치할 때만; 불일치는 notes 에 기록). apk/ipa 가 없고
    artifact.json 만 있으면 그 내용을 쓴다. 산출물 정보가 전혀 없으면 None.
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
    art.update(_manifest_version(target.manifest) if platform == "android" else _plist_version(p))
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
                 hooks: Any = None, traffic: Any = None, warnings: list[str] | None = None):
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
        self._startup_notes: list[tuple[str, str]] = []  # load_state 경고 (start 시 로그로 송출)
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
        self._watch_mode = "off"
        self._watch_stop: asyncio.Event | None = None
        self._pending_inputs: list[str] = []
        self._last_input_change = 0.0
        self._debounce_task: asyncio.Task | None = None
        # 선택 서비스: Frida 후킹(hooks.HookService / DemoFrida), 프록시 트래픽(flows.FlowService / DemoTraffic). 없으면 None
        self.hooks = hooks
        self.traffic = traffic
        self._bridge = EngineBridge(self)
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
        if self.run_on_start:
            self._spawn(self._startup_run())

    async def _startup_run(self) -> None:
        """시작 시 자동 점검: 첫 기기 상태 확인을 기다린 뒤 실행한다 (기기 미연결이면 기기 플러그인은 보류)."""
        if self._device_ready is not None:
            try:
                await asyncio.wait_for(self._device_ready.wait(), timeout=self.device_ready_timeout)
            except asyncio.TimeoutError:
                await self.log(f"기기 상태 확인 지연({int(self.device_ready_timeout)}초 초과) → 자동 점검 먼저 시작", "warn")
        await self.run_all(by="startup")

    async def stop(self) -> None:
        self._stopping = True
        for ctx in list(self._active_ctx.values()):
            ctx.cancel_event.set()          # 실행 중인 플러그인에 협조 중단 요청 (스레드 강제 종료 불가)
        if self._watch_stop is not None:
            self._watch_stop.set()
        await self._stop_services()         # 서비스 정리(세션 종료·분리)를 작업 취소보다 먼저, 서비스별 8초 상한
        for t in list(self._tasks):
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        failure = self.save_state()
        if failure:
            await self.log(f"종료 전 상태 저장 실패 ({failure}) → 마지막 저장 이후의 판정 유실, 파일 잠금·권한·디스크 공간 확인", "error")

    async def begin_stop(self) -> None:
        """종료 신호를 받은 서버가 열린 요청을 기다리기 전에 부른다: 새 점검을 시작하지 않고(후킹 종료에 따른 미부착 판정 방지) 후킹 서비스를 먼저
        종료한다. 나머지 정리와 오류·시간 초과 안내는 뒤이은 stop() 이 맡는다."""
        self._stopping = True
        stop = getattr(self.hooks, "stop", None)
        if not callable(stop):
            return
        try:
            res = stop()
            if inspect.isawaitable(res):
                await asyncio.wait_for(res, self.service_stop_timeout)
        except Exception:  # noqa: BLE001
            pass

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
        만든다(이미 마스킹된 값). 오류: 알 수 없는 항목·종류·action 과 상한 초과는 ValueError, 서비스가 모르는 참조와 지정되지 않은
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
        d["group_title"] = self.checklist.group_title(item.group)
        d["state"] = st.to_dict()
        d["running"] = item_id in self._active                                  # 플러그인 스레드 실행 중
        d["queued"] = item_id in self._running and item_id not in self._active  # 실행 슬롯 대기 (표시: 대기)
        d["device_wait"] = item_id in self._device_waiting                      # 기기 미연결로 기기 플러그인 보류
        # 수동 판정 고정 항목은 스케줄러가 건너뛰므로 예약이 남아 있어도 카운트다운을 내보내지 않는다
        d["next_run"] = None if st.locked else self._next_run_in(item_id)
        d["files"] = self._result_files(st)
        return d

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
        groups = []
        for g in self.checklist.groups:
            ids = [iid for iid, it in self.items.items() if it.group == g["id"]]
            gc = {s.value: 0 for s in Status}
            for iid in ids:
                gc[self.states[iid].status.value] += 1
            groups.append({"id": g["id"], "title": g["title"], "total": len(ids),
                           "applicable": len(ids) - gc["na"], "done": gc["pass"] + gc["fail"],
                           "fail": gc["fail"], "review": gc["review"], "counts": gc})
        return {"counts": counts, "total": total, "applicable": applicable, "done": done,
                "progress": (done / applicable) if applicable else 0.0, "fail_high": fail_high,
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
        await asyncio.gather(*(self.run_item(iid, by=by, unlock=include_locked) for iid in targets),
                             return_exceptions=True)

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
            specs = list(checks) if checks else list(item.checks)
            executed: list[tuple[str, CheckResult]] = []       # (스펙 이름, 결과)
            deferred: list[str] = []
            for spec in specs:
                if self._deferred_now(spec.name):
                    deferred.append(spec.name)
                    continue
                try:
                    res = await self._run_check(item, spec)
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
            previous = st.results
            results = {**previous, **{name: r.to_dict() for name, r in executed}}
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
            ran = any(r.status != RESULT_SKIP for _, r in executed)
            if unlocked and not ran:
                # 잠금 해제 재점검인데 실행한 스펙이 전부 skip: 교체할 자동 결과가 없으므로 수동 판정·비고·증적을 유지하고 잠금을 복원한다.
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
            # 갱신 시각·주체는 판정 근거가 바뀔 때만: 상태 변화, 잠금 해제 재점검, 실행한 스펙(skip 제외)의 상태·요약이 이전 결과와
            # 다름. 같은 결과를 반복하는 주기 스펙은 갱신 시각을 유지한다 (대시보드 "갱신" = 판정 근거 변경 시각, 이력도 상태 변화만).
            # 실행한 스펙이 전부 skip 이고 상태도 그대로면(타 플랫폼 스펙 공회전 등) 판정 로그도 남기지 않는다
            changed = (status != prev or unlocked
                       or any(_verdict_changed(previous.get(name), r) for name, r in executed if r.status != RESULT_SKIP))
            actor = f"auto({by})"
            if changed:
                st.updated_at = now_iso()
                st.updated_by = actor
            if status != prev:
                self._push_history(st, actor, "auto")
            if ran or status != prev:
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
            if st.status != Status.RUNNING and not st.locked:
                st.status = Status.RUNNING       # 첫 플러그인이 실제로 시작된 시점에만 점검중으로 표시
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
        res.check = spec.name
        res.ts = now_iso()
        return res

    @staticmethod
    def _aggregate(results: dict[str, dict[str, Any]]) -> tuple[Status, str, list[str]]:
        active = [r for r in results.values() if r.get("status") != RESULT_SKIP]
        if not active:
            skips = "; ".join(f"[{r.get('check')}] {r.get('summary', '')}" for r in results.values())
            return Status.PENDING, f"자동 점검 조건 미충족: {skips}"[:400], []
        active.sort(key=lambda r: _ORDER.get(r.get("status"), 9))
        top = active[0]["status"]
        status = {"fail": Status.FAIL, "review": Status.REVIEW, "error": Status.ERROR, "pass": Status.PASS}[top]
        note = "; ".join(f"[{r.get('check')}] {r.get('summary', '')}" for r in active)
        evidence: list[str] = []
        for r in active:
            evidence.append(f"[{r.get('check')}] {r.get('summary', '')} ({r.get('ts', '')})")
            evidence.extend(f"  {line}" for line in r.get("evidence", [])[:40])
        skipped = [r for r in results.values() if r.get("status") == RESULT_SKIP]
        if skipped:
            note += " | 미수행: " + "; ".join(f"[{r.get('check')}] {r.get('summary', '')}" for r in skipped)
        return status, note, evidence

    # ------------------------------------------------------------------ scheduler
    def _schedulable(self, spec: CheckSpec) -> bool:
        """플러그인의 platforms 가 대상 플랫폼을 포함할 때만 주기 예약 (타 플랫폼 스펙의 공회전 방지)."""
        info = REGISTRY.get(spec.name)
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

    async def _artifact_task(self) -> None:
        try:
            art = await asyncio.to_thread(compute_artifact, self.target)
        except Exception as e:  # noqa: BLE001
            await self.log(f"아티팩트 정보 수집 실패: {e}", "warn")
            return
        self._artifact = art
        if not art:
            return
        digest = (art.get("sha256") or "")[:12] or "-"
        await self.log(f"아티팩트 기록: {art.get('name')} sha256 {digest} 버전 {art.get('version') or '-'} "
                       f"({art.get('version_source') or '버전 출처 없음'})")
        saved = self._saved_artifact or {}
        if saved.get("sha256") and art.get("sha256") and saved["sha256"] != art["sha256"]:
            await self.log(f"아티팩트 변경 감지: sha256 {saved['sha256'][:12]} → {digest} (저장된 결과는 이전 빌드 기준, "
                           f"전체 재점검 필요)", "warn")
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
        while not self._stopping:
            await asyncio.sleep(self.input_debounce)
            if time.monotonic() - self._last_input_change >= self.input_debounce - 0.05:
                break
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
        await self._rerun_static([p for p in paths if p not in script_paths])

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
        """상태 파일 저장(tmp 작성 후 교체) → 실패 사유 (성공이면 빈 문자열). OSError 는 3회 재시도 후 경고 로그로 남기고 예외를 전파하지 않는다."""
        if not self.state_path:
            return ""
        data = {"saved_at": now_iso(), "project": self.project_name, "checklist": self.checklist.name,
                "target": self.target.to_dict(),
                "items": {iid: st.to_dict() for iid, st in self.states.items()},
                "plugin_state": self._plugin_state_dump(),
                "artifact": ({"path": self._artifact.get("path"), "sha256": self._artifact.get("sha256"),
                              "version": self._artifact.get("version")} if self._artifact else None)}
        try:
            text = json.dumps(data, ensure_ascii=False, indent=1, default=_json_default)
        except (TypeError, ValueError) as e:
            self._log_soon(f"상태 파일 직렬화 실패 ({e}) → 이번 저장 생략", "warn")
            return str(e)
        last: OSError | None = None
        for attempt in range(1, SAVE_RETRIES + 1):
            try:
                self.state_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.state_path.with_suffix(".tmp")
                tmp.write_text(text, encoding="utf-8")
                tmp.replace(self.state_path)
                return ""
            except OSError as e:
                last = e
                if attempt < SAVE_RETRIES:
                    time.sleep(SAVE_RETRY_DELAY)
        self._log_soon(f"상태 파일 저장 실패 ({last}) → {SAVE_RETRIES}회 재시도 후 보류, 다음 저장 시점에 재시도 "
                       f"(파일 잠금·권한 확인: {self.state_path})", "warn")
        return str(last)

    def load_state(self) -> None:
        """상태 파일 복원. 해석 불가 파일은 .bak 으로 보존하고, 개별 항목 오류는 해당 항목만 미점검으로 둔다.

        plugin_state(플러그인 누적 상태) 와 artifact(이전 산출물 해시) 도 함께 복원한다.
        """
        if not self.state_path or not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            backup = self.state_path.with_name(self.state_path.name + ".bak")
            try:
                shutil.copyfile(self.state_path, backup)
                kept = f", 원본은 {backup.name} 으로 보존"
            except OSError:
                kept = ""
            self._startup_notes.append((f"상태 파일 해석 실패 ({e}) → 초기 상태로 시작{kept}", "warn"))
            return
        items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(items, dict):
            self._startup_notes.append(("상태 파일에 items 매핑 없음 → 초기 상태로 시작", "warn"))
            return
        failed: list[str] = []
        for iid, d in items.items():
            if iid not in self.states:
                continue
            try:
                st = ItemState.from_dict(d)
            except (ValueError, TypeError, KeyError, AttributeError) as e:
                failed.append(f"{iid} ({e})")
                continue
            if st.status == Status.RUNNING:
                st.status = Status.PENDING
            self.states[iid] = st
        if failed:
            shown = ", ".join(failed[:5]) + (f" 외 {len(failed) - 5}건" if len(failed) > 5 else "")
            self._startup_notes.append((f"상태 파일 항목 복원 실패 {len(failed)}건 → 해당 항목은 미점검으로 시작: {shown}", "warn"))
        failed_ids = {f.split(" ", 1)[0] for f in failed}
        plugin_state = data.get("plugin_state")
        restored = 0
        if isinstance(plugin_state, dict):
            for iid, checks in plugin_state.items():
                if iid not in self.states or iid in failed_ids or not isinstance(checks, dict):
                    continue
                for name, state in checks.items():
                    if isinstance(state, dict) and state:
                        self._ctx_state[(str(iid), str(name))] = dict(state)
                        restored += 1
        if restored:
            self._startup_notes.append((f"플러그인 누적 상태 복원: {restored}건 (logcat 커서·누적 탐지 수 등 이어서 집계)", "info"))
        art = data.get("artifact")
        if isinstance(art, dict):
            self._saved_artifact = art
