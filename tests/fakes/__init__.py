"""플러그인·서버·CLI·UI 테스트가 첫날부터 쓰는 서비스 가짜 (DESIGN §4.12 / §6.1 / §6.2 의 필드 이름을 그대로 따른다).

이 패키지는 xraygun.hooks / xraygun.flows 를 import 하지 않는다. 실제 서비스가 없어도 Engine(hooks=FakeHooksService(...),
traffic=FakeFlowService(...)) 와 create_app(engine) 이 동작하도록 서비스 프로토콜(enabled, description, run/stop/on_device,
reset_item, status, reachable, on_scripts_changed, scripts, end_active_session)과 플러그인이 호출하는 동기 메서드를 모두 제공한다.

공개 이름: FakeHooksService, FakeFlowService, FakeClock, make_flow, make_session, make_hook_event (고정 이름),
보조 생성기 make_body, make_script, 그리고 형태 정의 HookEvent, BufferSnapshot, SessionSignals, LintIssue, LintResult, Flow,
CaptureSession, IngestReport, ImportReport, flow_summary. 라벨 사전 STATE_KO·SCRIPT_STATE_KO·SCRIPT_MODE_KO·ORIGIN_KO·KIND_KO·
HOST_CLASS_KO·ATTRIBUTION_KO·CA_TRUST_KO 는 설계의 고정 값 복사본이다 (UI 테스트의 기대 문자열용).

모든 가짜는 호출을 `calls` 목록에 (메서드 이름, 인자...) 튜플로 기록하고, 테스트가 실행 사이에 상태를 바꿀 수 있는 설정자
(set_state, add_event, set_verdict, set_signal, set_bypass, set_restored / add_flow, add_session, set_active, set_warning)를 둔다.
"""
from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import itertools
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Iterable

# ---------------------------------------------------------------------------- 고정 라벨 (설계 복사본)
STATE_KO = {"idle": "미부착", "connecting": "연결 중", "waiting": "앱 대기", "spawned": "기동 후 부착 중", "attached": "부착됨",
            "detached": "분리됨", "error": "오류"}
SCRIPT_STATE_KO = {"pending": "대기", "loading": "로드 중", "loaded": "로드됨", "unloaded": "해제", "error": "오류", "destroyed": "소멸",
                   "disabled": "비활성"}
SCRIPT_MODE_KO = {"observe": "관측", "probe": "프로브", "technique": "우회", "custom": "사용자"}
ORIGIN_KO = {"builtin": "내장", "project": "프로젝트"}
KIND_KO = {"http": "HTTP", "websocket": "WebSocket", "tls_failed": "TLS 실패", "tls_ok": "TLS 협상", "tcp": "TCP"}
HOST_CLASS_KO = {"first_party": "1차", "app_static": "1차(정적)", "third_party_sdk": "제3자 SDK", "os_noise": "OS", "tracker": "추적",
                 "ip_literal": "IP 리터럴", "unknown": "미분류"}
ATTRIBUTION_KO = {"exact": "확정", "strong": "높음", "probable": "중간", "weak": "낮음", "excluded": "제외"}
CA_TRUST_KO = {"system": "시스템 저장소", "user": "사용자 저장소", "none": "미설치", "unknown": "미확인"}
REACHABLE_STATES = ("attached", "spawned", "waiting")      # detached 는 버퍼에 이벤트가 있을 때만 도달 가능
HOOK_KINDS = ("hello", "evidence", "finding", "verdict", "log", "file", "progress")
ATTRIBUTION_SCORES = {"exact": 1.0, "strong": 0.8, "probable": 0.6, "weak": 0.4, "excluded": 0.1}
PLATFORM_SUFFIXES = ("_android", "_ios")
_IP_RX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


class FakeClock:
    """주입용 시계: now() 는 epoch 초(벽시계), monotonic() 은 단조 시각. advance(seconds) 로 두 값을 함께 전진시킨다.

    필드: now_value (epoch 초), mono_value (단조 초). now_iso() 는 now() 의 ISO 8601(초 단위, 지역 시간대) 문자열.
    """

    def __init__(self, now: float = 1_700_000_000.0, mono: float = 1000.0) -> None:
        self.now_value = float(now)
        self.mono_value = float(mono)

    def now(self) -> float:
        return self.now_value

    def monotonic(self) -> float:
        return self.mono_value

    def advance(self, seconds: float) -> None:
        self.now_value += float(seconds)
        self.mono_value += float(seconds)

    def now_iso(self) -> str:
        return _iso(self.now_value)


# ---------------------------------------------------------------------------- 후킹 (§4.12 형태)

@dataclass
class HookEvent:
    """후킹 메시지 1건 (스키마 xraygun.hook/1 을 수집기가 정규화한 형태). kind 별로 쓰이는 필드만 채워진다.

    공통: seq(세션 내 단조 증가), ts(기기 epoch ms), script, kind, session, restored(복원 세션에서 온 이벤트).
    evidence: api, args(마스킹된 문자열), ret, tags, test, items, backtrace, extra, module, count/first_ts/last_ts(중복 병합).
    finding/verdict: status, summary, item(verdict 대상), items. log: level, msg. file: name, mime, path(evidence_dir 기준 POSIX).
    progress: extra["phase"] 등.
    """

    seq: int
    ts: float
    script: str
    kind: str
    api: str | None = None
    args: list[str] = field(default_factory=list)
    ret: str | None = None
    tags: list[str] = field(default_factory=list)
    test: str | None = None
    items: list[str] = field(default_factory=list)
    backtrace: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)
    module: str | None = None
    status: str | None = None
    summary: str | None = None
    item: str | None = None
    level: str | None = None
    msg: str | None = None
    name: str | None = None
    mime: str | None = None
    path: str | None = None
    count: int = 1
    first_ts: float | None = None
    last_ts: float | None = None
    restored: bool = False
    session: str | None = None

    @property
    def ref(self) -> str:
        """수동 지정 증적 참조 '<세션>:<seq>'."""
        return f"{self.session}:{self.seq}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SessionSignals:
    """세션 수준 신호 (BufferSnapshot.signals, status()['signals'])."""

    startup_terminated: bool = False
    probe_outcome: str = "pending"            # pending | terminated | callbacks | silent
    probe_loaded_at: str | None = None
    last_detach: dict[str, Any] | None = None  # {reason, crash_summary, ts}
    reconnects: int = 0
    restored_seconds: int = 0
    skew_ms: int | None = 0
    api_level: int | None = None
    os_version: str | None = None
    frida_server: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BufferSnapshot:
    """플러그인이 읽는 관측 버퍼 사본 (HookService.snapshot(names))."""

    events: list[HookEvent]
    verdicts: dict[tuple[str, str], HookEvent]
    counts: dict[str, int]
    signals: SessionSignals
    attached_seconds: int
    events_total: int
    bypass_active: list[str]
    probe_active: bool
    session_id: str | None
    restored_from: str | None
    skew_ms: int | None
    files: list[str]
    script_states: dict[str, str]
    dropped: int


@dataclass
class LintIssue:
    level: str      # error | warning | info
    line: int | None
    message: str


@dataclass
class LintResult:
    name: str
    path: str
    ok: bool
    issues: list[LintIssue]
    sha256: str


_HOOK_SEQ = itertools.count(1)


def make_hook_event(**overrides: Any) -> HookEvent:
    """기본값: crypto_params_android 의 evidence 이벤트 Cipher.getInstance("AES") → ecb-default 태그. 필드는 키워드로 덮어쓴다.

    seq 를 주지 않으면 모듈 전역 카운터로 단조 증가하고, ts 는 현재 시각(ms), session 은 'hk-20260101-000000-4242'.
    """
    kind = overrides.get("kind", "evidence")
    ev = HookEvent(
        seq=overrides.pop("seq", next(_HOOK_SEQ)),
        ts=overrides.pop("ts", time.time() * 1000),
        script=overrides.pop("script", "crypto_params_android"),
        kind=kind,
        session=overrides.pop("session", "hk-20260101-000000-4242"),
    )
    if kind == "evidence":
        ev.api = "javax.crypto.Cipher.getInstance"
        ev.args = ["AES"]
        ev.ret = "Cipher(AES/ECB/PKCS5Padding)"
        ev.tags = ["cipher", "ecb-default"]
        ev.test = "MASTG-TEST-0232"
    for key, value in overrides.items():
        if not hasattr(ev, key):
            raise TypeError(f"HookEvent 에 없는 필드: {key}")
        setattr(ev, key, value)
    if ev.first_ts is None:
        ev.first_ts = ev.ts
    if ev.last_ts is None:
        ev.last_ts = ev.ts
    return ev


def make_script(**overrides: Any) -> dict[str, Any]:
    """HookService.scripts() 목록 원소(ScriptMeta.to_dict() + 런타임 상태) 모양의 사전.

    키: name, path, origin(builtin|project), platforms, mode(observe|probe|technique|custom), items, tests, autorun, run_last,
    priority, bridges, params, frida, description, version, author, timeout, is_bundle, sha256, lint{errors, warnings},
    state(SCRIPT_STATE_KO 키), events, errors, loaded_at, line_offset, stale, progress, bridges_loaded, error.
    """
    name = overrides.get("name", "crypto_params_android")
    platforms = overrides.get("platforms")
    if platforms is None:
        platforms = ["ios"] if name.endswith("_ios") else (["android"] if name.endswith("_android") else ["android", "ios"])
    entry: dict[str, Any] = {
        "name": name, "path": f"/xraygun/{name}.js", "origin": "builtin", "platforms": list(platforms), "mode": "observe",
        "items": [], "tests": [], "autorun": True, "run_last": False, "priority": 50, "bridges": ["java"] if "android" in platforms else ["objc"],
        "params": {}, "frida": ">=17", "description": "", "version": "1", "author": "", "timeout": 30, "is_bundle": False,
        "sha256": hashlib.sha256(name.encode()).hexdigest(), "lint": {"errors": 0, "warnings": 0},
        "state": "loaded", "events": 0, "errors": 0, "loaded_at": None, "line_offset": 0, "stale": False, "progress": None,
        "bridges_loaded": [], "error": None,
    }
    for key, value in overrides.items():
        if key not in entry:
            raise TypeError(f"스크립트 목록 원소에 없는 키: {key}")
        entry[key] = value
    if entry["mode"] in ("probe", "technique") and "autorun" not in overrides:
        entry["autorun"] = False
    if entry["mode"] == "probe" and "run_last" not in overrides:
        entry["run_last"] = True
    return entry


def _as_event(value: Any) -> HookEvent:
    if isinstance(value, HookEvent):
        return value
    if isinstance(value, dict):
        return make_hook_event(**value)
    raise TypeError(f"HookEvent 또는 매핑이어야 함: {type(value).__name__}")


class FakeHooksService:
    """HookService 의 플러그인·엔진 대면 표면을 흉내 낸다 (xraygun.hooks 미사용).

    생성 인자 (모두 선택): state(HookState 값, 기본 attached), scripts(목록 원소 사전·make_script 결과·이름 문자열), events(HookEvent
    또는 매핑), verdicts({(script, item): HookEvent} 또는 verdict 이벤트 목록), signals(SessionSignals 또는 매핑), bypass_active,
    restored_from, enabled, description, platform, package, session_id, pid, attached_seconds, skew_ms, load_states({이름: ensure_loaded
    상태}), disabled(hooks.disabled), probe_gate, lint_results, scripts_dir(엔진 입력 감시 라우팅용), autobind, mode, detail, diagnostic,
    reachable(None 이면 state 로 계산), restored_events, device, frida, clock(FakeClock), builtin_names(resolve_scripts 가 아는 추가 이름).

    기록: calls 목록 (예: ("ensure_loaded", [names], args), ("command", action, kw), ("run", bridge), ("stop",), ("on_device", bool),
    ("reset_item", id), ("on_scripts_changed", paths), ("snapshot", names), ("events", ...)). bridge 는 run() 이 받은 EngineBridge.
    설정자: set_state, add_event, set_verdict, set_signal, set_bypass, set_restored, set_load_state.
    """

    def __init__(self, state: str = "attached", scripts: Iterable[Any] | None = None, events: Iterable[Any] | None = None,
                 verdicts: Any = None, signals: Any = None, bypass_active: Iterable[str] | None = None,
                 restored_from: str | None = None, *, enabled: bool = True, description: str | None = None,
                 platform: str = "android", package: str = "com.example.demoapp", session_id: str = "hk-20260101-000000-4242",
                 pid: int | None = 4242, attached_seconds: int = 300, skew_ms: int | None = 0,
                 load_states: dict[str, str] | None = None, disabled: Iterable[str] = (), probe_gate: bool = True,
                 lint_results: Iterable[LintResult] | None = None, scripts_dir: str | None = None, autobind: bool = True,
                 mode: str = "attach", detail: str | None = None, diagnostic: str | None = None, reachable: bool | None = None,
                 restored_events: int = 0, device: dict[str, Any] | None = None, frida: dict[str, Any] | None = None,
                 clock: FakeClock | None = None, builtin_names: Iterable[str] = ()) -> None:
        self.enabled = enabled
        self.state = state
        self.platform = platform
        self.package = package
        self.session_id = session_id
        self.pid = pid
        self.mode = mode
        self.description = description or f"fake(시뮬레이션, Frida) → {package}"
        self.detail = detail
        self.diagnostic = diagnostic
        self.attached_seconds = attached_seconds
        self.skew_ms = skew_ms
        self.restored_from = restored_from
        self.restored_events = restored_events
        self.bypass_active: list[str] = list(bypass_active or [])
        self.probe_active = False
        self.probe_gate_value = probe_gate
        self.load_states: dict[str, str] = dict(load_states or {})
        self.disabled: set[str] = set(disabled)
        self.lint_results: list[LintResult] = list(lint_results or [])
        self.scripts_dir = scripts_dir
        self.autobind = autobind
        self.builtin_names: set[str] = set(builtin_names)
        self.clock = clock or FakeClock()
        self.device = device or {"id": "demo", "name": "Demo Pixel 7 (rooted)" if platform == "android" else "Demo iPhone 12 (jailbroken)",
                                 "type": "usb", "os": "Android 14" if platform == "android" else "iOS 17.2",
                                 "api_level": 34 if platform == "android" else None, "arch": "arm64", "access": "full"}
        self.frida = frida or {"host": "17.26.2", "server": "17.26.2", "runtime": "QJS", "version_match": True, "policy": "warn"}
        self.signals = signals if isinstance(signals, SessionSignals) else SessionSignals(**(signals or {}))
        self.dropped = 0
        self.invalid = 0
        self.legacy = 0
        self.files: list[str] = []
        self.calls: list[tuple[Any, ...]] = []
        self.bridge: Any = None
        self._explicit_reachable = reachable
        self._stopped = asyncio.Event()
        self.catalogue: list[dict[str, Any]] = []
        for entry in scripts or []:
            self.catalogue.append(make_script(name=entry) if isinstance(entry, str) else (make_script(**entry) if "path" not in entry else dict(entry)))
        self.events_list: list[HookEvent] = [_as_event(e) for e in (events or [])]
        self.verdicts: dict[tuple[str, str], HookEvent] = {}
        if isinstance(verdicts, dict):
            for key, value in verdicts.items():
                ev = _as_event(value)
                self.verdicts[(key[0], key[1])] = ev
        else:
            for value in verdicts or []:
                ev = _as_event(value)
                self.verdicts[(ev.script, str(ev.item))] = ev
        self._seq = max([e.seq for e in self.events_list] + [v.seq for v in self.verdicts.values()] + [0])

    # ------------------------------------------------------------------ 설정자
    def set_state(self, state: str, *, detail: str | None = None, diagnostic: str | None = None) -> None:
        """상태 전환. 도달성이 바뀌면 run() 이 받은 bridge.hooks_reachable_changed 를 실제 서비스처럼 호출한다."""
        before = self.reachable()
        self.state = state
        if detail is not None:
            self.detail = detail
        if diagnostic is not None:
            self.diagnostic = diagnostic
        after = self.reachable()
        if before != after and self.bridge is not None and callable(getattr(self.bridge, "hooks_reachable_changed", None)):
            self.bridge.hooks_reachable_changed(after)

    def add_event(self, **overrides: Any) -> HookEvent:
        """이벤트 추가 (seq 자동 증가, session 은 서비스 세션). 반환값의 ref 로 수동 지정 증적 테스트가 가능하다."""
        self._seq += 1
        overrides.setdefault("seq", self._seq)
        overrides.setdefault("session", self.session_id)
        overrides.setdefault("ts", self.clock.now() * 1000)
        ev = make_hook_event(**overrides)
        if ev.kind == "verdict" and ev.item:
            self.verdicts[(ev.script, ev.item)] = ev
        else:
            self.events_list.append(ev)
        if ev.kind == "file" and ev.path:
            self.files.append(ev.path)
        return ev

    def set_verdict(self, script: str, item: str, status: str, summary: str, **extra: Any) -> HookEvent:
        return self.add_event(kind="verdict", script=script, item=item, status=status, summary=summary, **extra)

    def set_signal(self, **kwargs: Any) -> None:
        for key, value in kwargs.items():
            if not hasattr(self.signals, key):
                raise TypeError(f"SessionSignals 에 없는 필드: {key}")
            setattr(self.signals, key, value)

    def set_bypass(self, names: Iterable[str]) -> None:
        self.bypass_active = list(names)

    def set_restored(self, session_id: str | None, events: int = 0, seconds: int = 0) -> None:
        self.restored_from = session_id
        self.restored_events = events
        self.signals.restored_seconds = seconds

    def set_load_state(self, name: str, state: str) -> None:
        self.load_states[name] = state

    # ------------------------------------------------------------------ 엔진 대면 프로토콜
    def reachable(self) -> bool:
        if self._explicit_reachable is not None:
            return self._explicit_reachable
        if self.state in REACHABLE_STATES:
            return True
        return self.state == "detached" and bool(self.events_list or self.verdicts)

    def status(self) -> dict[str, Any]:
        counts = {kind: 0 for kind in HOOK_KINDS}
        for ev in self.events_list:
            counts[ev.kind] = counts.get(ev.kind, 0) + 1
        counts["verdict"] += len(self.verdicts)
        counts.update({"invalid": self.invalid, "legacy": self.legacy, "dropped": self.dropped, "restored": self.restored_events})
        total = len(self.events_list) + len(self.verdicts)
        scripts = self.scripts()
        state_ko = STATE_KO.get(self.state, self.state)
        detail = self.detail if self.detail is not None else f"{self.package} pid {self.pid} ({self.mode})"
        return {
            "enabled": self.enabled, "state": self.state, "state_ko": state_ko, "mode": self.mode, "detail": detail,
            "reachable": self.reachable(), "device_reachable": self.state not in ("idle", "error"),
            "waiting_since": self.clock.now_iso() if self.state == "waiting" else None,
            "device": dict(self.device), "frida": dict(self.frida), "pid": self.pid if self.state in REACHABLE_STATES else None,
            "process": self.package, "session_id": self.session_id, "attached_at": _iso(self.clock.now() - self.attached_seconds),
            "uptime_s": self.attached_seconds, "reconnects": self.signals.reconnects, "skew_ms": self.skew_ms,
            "restored_from": self.restored_from, "restored_events": self.restored_events,
            "detached": ({"reason": self.signals.last_detach.get("reason"), "reason_ko": "프로세스 종료", "crash": None,
                          "ts": self.signals.last_detach.get("ts")} if self.state == "detached" and self.signals.last_detach else None),
            "scripts": scripts, "bypass_active": list(self.bypass_active), "probe_active": self.probe_active,
            "counts": counts, "signals": self.signals.to_dict(), "diagnostic": self.diagnostic,
            "evidence_dir": f"hooks/{self.session_id}",
            "message": f"{state_ko} (스크립트 {len(scripts)}개, 이벤트 {total}건)",
        }

    def scripts(self) -> list[dict[str, Any]]:
        """스크립트 목록 사본 (state/events/errors 는 현재 버퍼 기준)."""
        out: list[dict[str, Any]] = []
        for entry in self.catalogue:
            copy = dict(entry)
            copy["events"] = sum(1 for e in self.events_list if e.script == entry["name"])
            copy["state"] = self.load_states.get(entry["name"], "disabled" if entry["name"] in self.disabled else entry.get("state", "loaded"))
            out.append(copy)
        return out

    def events(self, scripts: list[str] | None = None, since_seq: int = 0, *, kinds: tuple[str, ...] | None = None,
               items: tuple[str, ...] | None = None, limit: int = 1000) -> list[HookEvent]:
        self.calls.append(("events", list(scripts) if scripts is not None else None, since_seq, kinds, items, limit))
        out = [e for e in self.events_list if e.seq > since_seq and (scripts is None or e.script in scripts)
               and (kinds is None or e.kind in kinds) and (items is None or any(i in e.items or i == e.item for i in items))]
        return out[:limit]

    def event_ref(self, ref: str) -> str:
        """세션을 생략한 참조에 현재 세션을 붙인다."""
        session, _, seq = str(ref).rpartition(":")
        return f"{self.session_id}:{seq}" if not session and seq.isdigit() and self.session_id else str(ref)

    def event(self, ref: str) -> HookEvent | None:
        """'<세션>:<seq>' 또는 '<seq>' 로 이벤트 조회 (버퍼·판정 포함)."""
        text = str(ref)
        session, _, seq_text = text.rpartition(":")
        if not seq_text.isdigit():
            return None
        seq = int(seq_text)
        for ev in list(self.events_list) + list(self.verdicts.values()):
            if ev.seq == seq and (not session or ev.session == session):
                return ev
        return None

    def snapshot(self, scripts: list[str]) -> BufferSnapshot:
        names = list(scripts)
        self.calls.append(("snapshot", names))
        events = [e for e in self.events_list if e.script in names]
        verdicts = {key: ev for key, ev in self.verdicts.items() if key[0] in names}
        counts = {"evidence": 0, "finding": 0, "verdict": len(verdicts), "log": 0, "file": 0, "progress": 0, "hello": 0}
        for ev in events:
            counts[ev.kind] = counts.get(ev.kind, 0) + 1
        counts.update({"invalid": self.invalid, "legacy": self.legacy, "dropped": self.dropped, "restored": self.restored_events})
        files = [f"hooks/{self.session_id}/{name}.jsonl" for name in names] + [e.path for e in events if e.kind == "file" and e.path]
        states = {name: self.load_states.get(name, "disabled" if name in self.disabled else "loaded") for name in names}
        return BufferSnapshot(events=events, verdicts=verdicts, counts=counts, signals=SessionSignals(**self.signals.to_dict()),
                              attached_seconds=self.attached_seconds + self.signals.restored_seconds,
                              events_total=len(self.events_list) + len(self.verdicts), bypass_active=list(self.bypass_active),
                              probe_active=self.probe_active, session_id=self.session_id, restored_from=self.restored_from,
                              skew_ms=self.skew_ms, files=files, script_states=states, dropped=self.dropped)

    def ensure_loaded(self, names: list[str], args: dict[str, Any] | None = None) -> dict[str, str]:
        """적용 요청 기록 후 상태 반환: load_states 지정값 > hooks.disabled → disabled > 타 플랫폼 → unsupported-platform >
        autorun 꺼진 probe/technique → pending > 그 외 loaded."""
        self.calls.append(("ensure_loaded", list(names), dict(args or {})))
        out: dict[str, str] = {}
        by_name = {entry["name"]: entry for entry in self.catalogue}
        for name in names:
            if name in self.load_states:
                out[name] = self.load_states[name]
            elif name in self.disabled:
                out[name] = "disabled"
            elif name in by_name and self.platform not in by_name[name]["platforms"]:
                out[name] = "unsupported-platform"
            elif name in by_name and by_name[name]["mode"] in ("probe", "technique") and not by_name[name]["autorun"]:
                out[name] = "pending"
            else:
                out[name] = "loaded"
                if name in by_name:
                    by_name[name]["state"] = "loaded"
        return out

    def resolve_scripts(self, refs: list[str], platform: str) -> list[str]:
        """참조 해석: 'builtin:' 접두사 제거, 플랫폼 접미사 보완(crypto_params → crypto_params_android), 타 플랫폼 참조는 조용히
        제외, 알 수 없는 참조는 KeyError('후킹 스크립트 없음: ...')."""
        known = {entry["name"]: entry for entry in self.catalogue}
        names = set(known) | self.builtin_names
        other = "_ios" if platform == "android" else "_android"
        out: list[str] = []
        for raw in refs:
            ref = str(raw).split(":", 1)[1] if str(raw).startswith("builtin:") else str(raw)
            if ref in names:
                entry = known.get(ref)
                if ref.endswith(other) or (entry is not None and platform not in entry["platforms"]):
                    continue
                out.append(ref)
            elif f"{ref}_{platform}" in names:
                out.append(f"{ref}_{platform}")
            elif ref.endswith(other) or f"{ref}{other}" in names:
                continue
            else:
                raise KeyError(f"후킹 스크립트 없음: {ref} → xraygun hooks list 로 확인")
        return out

    def probe_gate(self) -> bool:
        return self.probe_gate_value

    async def command(self, action: str, *, script: str | None = None, mode: str | None = None, params: dict | None = None,
                      session: str | None = None, **kw: Any) -> dict[str, Any]:
        """attach|detach|restart|load|unload|reload|probe|import 기록 후 단순 전환, status() 반환."""
        self.calls.append(("command", action, {"script": script, "mode": mode, "params": params, "session": session, **kw}))
        if action == "attach":
            self.set_state("attached")
            if mode:
                self.mode = mode
        elif action == "detach":
            self.set_state("idle")
        elif action == "restart":
            self.events_list.clear()
            self.verdicts.clear()
            self.restored_from = None
            self.session_id = f"hk-restart-{len(self.calls)}"
            self.set_state("attached")
        elif action == "probe":
            self.probe_active = True
            self.load_states[f"hook_detection_probe_{self.platform}"] = "loaded"
        elif action in ("load", "reload") and script:
            self.load_states[script] = "loaded"
            for entry in self.catalogue:
                if entry["name"] == script and entry["mode"] == "technique" and script not in self.bypass_active:
                    self.bypass_active.append(script)
        elif action == "unload" and script:
            self.load_states[script] = "unloaded"
            if script in self.bypass_active:
                self.bypass_active.remove(script)
        elif action == "import" and session:
            self.set_restored(session, events=self.restored_events)
        return self.status()

    def reset_item(self, item_id: str) -> None:
        self.calls.append(("reset_item", item_id))

    def on_scripts_changed(self, paths: list[str]) -> None:
        self.calls.append(("on_scripts_changed", list(paths)))

    def lint(self, paths: list[str] | None = None) -> list[LintResult]:
        self.calls.append(("lint", list(paths) if paths is not None else None))
        return list(self.lint_results)

    async def run(self, bridge: Any) -> None:
        self.bridge = bridge
        self.calls.append(("run", bridge))
        self._stopped = asyncio.Event()
        try:
            await self._stopped.wait()
        except asyncio.CancelledError:
            self.calls.append(("run-cancelled",))
            raise
        self.calls.append(("run-done",))

    async def stop(self) -> None:
        self.calls.append(("stop",))
        self._stopped.set()

    async def on_device(self, connected: bool) -> None:
        self.calls.append(("on_device", bool(connected)))

    def calls_named(self, name: str) -> list[tuple[Any, ...]]:
        return [c for c in self.calls if c and c[0] == name]


# ---------------------------------------------------------------------------- 트래픽 (§6.1 / §6.2 형태)

def make_body(**overrides: Any) -> dict[str, Any]:
    """Body 사전: present, streamed, size, sha256(원본 전체 본문), content_type, encoding, truncated, preview(마스킹), file."""
    body: dict[str, Any] = {"present": True, "streamed": False, "size": 42, "sha256": hashlib.sha256(b"demo").hexdigest(),
                            "content_type": "application/json", "encoding": "utf-8", "truncated": False,
                            "preview": '{"user": "<marker:1>", "token": "<masked:28>"}', "file": None}
    for key, value in overrides.items():
        if key not in body:
            raise TypeError(f"Body 에 없는 키: {key}")
        body[key] = value
    return body


@dataclass
class Flow:
    """정규화된 플로우 (§6.1). request/response 는 사전(method, scheme, host, port, path, query, url, http_version, headers, body)
    이며 body 는 make_body 모양의 사전. attribution = {level, score, methods, foreground_app}. source = {tool, version, kind, file,
    index, listener}. client = {ip, port, tls, tls_version, cipher, sni, alpn}, server = {host, ip, port, tls_version, cipher, alpn,
    cert_fingerprint, cert_subject, cert_issuer}.
    """

    id: str
    kind: str
    session: str | None
    source: dict[str, Any]
    ts: float
    ts_end: float | None
    client: dict[str, Any]
    server: dict[str, Any]
    request: dict[str, Any] | None
    response: dict[str, Any] | None
    error: dict[str, Any] | None
    websocket: dict[str, Any] | None
    host_class: str
    first_party_source: str
    attribution: dict[str, Any]
    tags: list[str]
    jwt: list[dict[str, Any]]
    sensitive_hits: list[str]
    markers: list[str]
    ca_trust: str
    bypass_active: list[str]
    count: int
    mask_mode: str

    @property
    def host(self) -> str:
        return str((self.request or {}).get("host") or self.server.get("host") or self.client.get("sni") or "")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_flow(**overrides: Any) -> Flow:
    """기본값: 세션 cap-demo 의 1차 도메인 api.demo.test 로 가는 복호화된 HTTPS GET /v1/profile → 200 (귀속 strong 0.8, 태그 decrypted).

    id 를 주지 않으면 'f-' + sha1(method|url|ts)[:12]. 자주 쓰는 덮어쓰기: kind, host(request.host 와 server.host 를 함께 바꿈),
    method, path, scheme, status, tags, host_class, attribution(사전 또는 level 문자열), session, ca_trust, ts, error, client, server.
    """
    host = overrides.pop("host", "api.demo.test")
    method = overrides.pop("method", "GET")
    path = overrides.pop("path", "/v1/profile")
    scheme = overrides.pop("scheme", "https")
    status = overrides.pop("status", 200)
    kind = overrides.pop("kind", "http")
    ts = overrides.pop("ts", time.time())
    port = overrides.pop("port", 443 if scheme == "https" else 80)
    level = overrides.pop("attribution", "strong")
    attribution = level if isinstance(level, dict) else {"level": level, "score": ATTRIBUTION_SCORES.get(level, 0.5),
                                                          "methods": ["session", "host_class:first_party"], "foreground_app": None}
    tags = overrides.pop("tags", None)
    if tags is None:
        tags = ["decrypted"] if (kind == "http" and scheme == "https") else (["cleartext"] if kind in ("http", "tcp") and scheme == "http" else [])
    url = f"{scheme}://{host}{path}"
    flow_id = overrides.pop("id", "f-" + hashlib.sha1(f"{kind}|{method}|{url}|{int(ts * 1000)}".encode()).hexdigest()[:12])
    request = None if kind in ("tls_failed", "tls_ok", "tcp") else {
        "method": method, "scheme": scheme, "host": host, "port": port, "path": path, "query": [], "url": url,
        "http_version": "HTTP/2", "headers": [["authorization", "Bearer <masked:40>"], ["user-agent", "DemoApp/1.4.2"]],
        "body": make_body(present=False, size=0, sha256=None, preview="", content_type="")}
    response = None if request is None or status is None else {
        "status": status, "reason": "OK" if status == 200 else "", "http_version": "HTTP/2",
        "headers": [["content-type", "application/json"], ["cache-control", "no-store"]], "body": make_body()}
    error = overrides.pop("error", {"msg": f"The client does not trust the proxy's certificate for {host}", "ts": ts}
                          if kind == "tls_failed" else None)
    if kind == "tls_failed" and "handshake_failed" not in tags:
        tags = list(tags) + ["handshake_failed"]
    flow = Flow(
        id=flow_id, kind=kind, session=overrides.pop("session", "cap-demo"),
        source=overrides.pop("source", {"tool": "mitmproxy", "version": "12.3.1", "kind": "live", "file": None, "index": None,
                                        "listener": "127.0.0.1:8080"}),
        ts=ts, ts_end=overrides.pop("ts_end", ts + 0.2),
        client=overrides.pop("client", {"ip": "127.0.0.1", "port": 40000, "tls": scheme == "https", "tls_version": "TLSv1.3" if scheme == "https" else None,
                                        "cipher": "TLS_AES_128_GCM_SHA256" if scheme == "https" else None, "sni": host if scheme == "https" else None,
                                        "alpn": "h2" if scheme == "https" else None}),
        server=overrides.pop("server", {"host": host, "ip": "203.0.113.10", "port": port, "tls_version": "TLSv1.3" if scheme == "https" else None,
                                        "cipher": "TLS_AES_128_GCM_SHA256" if scheme == "https" else None, "alpn": "h2" if scheme == "https" else None,
                                        "cert_fingerprint": None, "cert_subject": None, "cert_issuer": None}),
        request=overrides.pop("request", request), response=overrides.pop("response", response), error=error,
        websocket=overrides.pop("websocket", None), host_class=overrides.pop("host_class", "first_party"),
        first_party_source=overrides.pop("first_party_source", "config"), attribution=attribution, tags=list(tags),
        jwt=overrides.pop("jwt", []), sensitive_hits=overrides.pop("sensitive_hits", []), markers=overrides.pop("markers", []),
        ca_trust=overrides.pop("ca_trust", "unknown"), bypass_active=overrides.pop("bypass_active", []),
        count=overrides.pop("count", 1), mask_mode=overrides.pop("mask_mode", "full"),
    )
    if overrides:
        raise TypeError(f"Flow 에 없는 필드: {', '.join(overrides)}")
    return flow


@dataclass
class CaptureSession:
    """캡처 세션 (§6.1, flows/sessions.json 원소). ended_reason ∈ operator|server-stop|replaced|None; tweaks ∈ ssl-kill-switch|
    trust-user-certs-module|기타 자유 문자열; markers 원소 {kind: consent|phase, label, ts}."""

    id: str
    name: str
    started: str
    ended: str | None
    ended_reason: str | None
    auto: bool
    device: str | None
    platform: str
    app: str
    proxy: dict[str, Any]
    ca_trust: str
    ca_hash: str | None
    ca_fingerprint: str | None
    tls_floor_lowered: bool
    tweaks: list[str]
    bypass_active: list[str]
    hook_session_id: str | None
    skew_ms: int | None
    markers: list[dict[str, Any]]
    notes: str
    flows: int
    tls_failures: int
    proxy_reachable: bool | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_session(**overrides: Any) -> CaptureSession:
    """기본값: id cap-demo, 진행 중(ended None), ca_trust unknown, auto False, usb 전송 mitmproxy 127.0.0.1:8080."""
    started = overrides.pop("started", _iso(time.time() - 600))
    sess = CaptureSession(
        id=overrides.pop("id", "cap-demo"), name=overrides.pop("name", "1단계 CA 미설치"), started=started,
        ended=overrides.pop("ended", None), ended_reason=overrides.pop("ended_reason", None), auto=overrides.pop("auto", False),
        device=overrides.pop("device", "demo"), platform=overrides.pop("platform", "android"),
        app=overrides.pop("app", "com.example.demoapp"),
        proxy=overrides.pop("proxy", {"tool": "mitmproxy", "listen": "127.0.0.1:8080", "transport": "usb"}),
        ca_trust=overrides.pop("ca_trust", "unknown"), ca_hash=overrides.pop("ca_hash", None),
        ca_fingerprint=overrides.pop("ca_fingerprint", None), tls_floor_lowered=overrides.pop("tls_floor_lowered", False),
        tweaks=list(overrides.pop("tweaks", [])), bypass_active=list(overrides.pop("bypass_active", [])),
        hook_session_id=overrides.pop("hook_session_id", None), skew_ms=overrides.pop("skew_ms", None),
        markers=list(overrides.pop("markers", [])), notes=overrides.pop("notes", ""), flows=overrides.pop("flows", 0),
        tls_failures=overrides.pop("tls_failures", 0), proxy_reachable=overrides.pop("proxy_reachable", True),
    )
    if overrides:
        raise TypeError(f"CaptureSession 에 없는 필드: {', '.join(overrides)}")
    return sess


@dataclass
class IngestReport:
    accepted: int
    rejected: list[dict[str, Any]]
    session: str | None


@dataclass
class ImportReport:
    kind: str
    file: str
    file_sha256: str
    imported: int
    merged: int
    skipped: int
    invalid: int
    elapsed_s: float
    notes: list[str]


def flow_summary(flow: Flow) -> dict[str, Any]:
    """REST 목록·WS 행 모양 (§6.1 flow_summary)."""
    request, response = flow.request or {}, flow.response or {}
    return {"id": flow.id, "ts": flow.ts, "kind": flow.kind, "method": request.get("method"), "scheme": request.get("scheme"),
            "host": flow.host, "port": request.get("port") or flow.server.get("port"), "path": request.get("path"),
            "status": response.get("status"), "http_version": request.get("http_version"), "tls_version": flow.client.get("tls_version"),
            "tls_failed": flow.kind == "tls_failed", "host_class": flow.host_class, "attr": flow.attribution.get("level"),
            "score": flow.attribution.get("score"), "session": flow.session, "tags": list(flow.tags),
            "sensitive": bool(flow.sensitive_hits or flow.markers), "size": (response.get("body") or {}).get("size"),
            "source_tool": flow.source.get("tool")}


def _as_flow(value: Any) -> Flow:
    if isinstance(value, Flow):
        return value
    if isinstance(value, dict):
        return make_flow(**value)
    raise TypeError(f"Flow 또는 매핑이어야 함: {type(value).__name__}")


def _as_session(value: Any) -> CaptureSession:
    if isinstance(value, CaptureSession):
        return value
    if isinstance(value, dict):
        return make_session(**value)
    raise TypeError(f"CaptureSession 또는 매핑이어야 함: {type(value).__name__}")


def _match_host(host: str, patterns: Iterable[str]) -> bool:
    host = host.lower()
    for pattern in patterns:
        p = str(pattern).lower().split(":", 1)[0]
        if host == p or fnmatch.fnmatchcase(host, p) or (p.startswith("*.") and host == p[2:]):
            return True
    return False


class FakeFlowService:
    """FlowService 의 플러그인·엔진·서버 대면 표면을 흉내 낸다 (xraygun.flows 미사용).

    생성 인자 (모두 선택): flows(Flow 또는 make_flow 키워드 사전 목록), sessions(CaptureSession 또는 사전 목록), active(활성 세션 id
    또는 CaptureSession; None 이면 ended 가 None 인 첫 세션), first_party(1차 도메인 패턴), stats(stats() 결과에 덧씌울 값),
    enabled, description, first_party_source(config|api_hosts|static|none), warning(stats()['warning']; None 이면 비세션 플로우가 있을 때
    자동으로 '캡처 세션 없음 → xraygun flows session start'), host_classes({호스트: 분류} 덮어쓰기), os_noise/trackers(호스트 패턴),
    clock(FakeClock), received_any(첫 플로우 수신 여부; None 이면 flows 존재 여부), operator_session_started.

    기록: calls 목록 (("run", bridge), ("stop",), ("on_device", bool), ("reset_item", id), ("end_active_session", reason),
    ("ingest", n, session, source_ip), ("import_file", path, kind, session, responses), ("session_action", action, fields),
    ("snapshot_for", ...), ("select_session", ...)). 설정자: add_flow, add_session, set_active, set_warning.
    """

    UNSESSIONED_WARNING = "캡처 세션 없음 → xraygun flows session start"

    def __init__(self, flows: Iterable[Any] | None = None, sessions: Iterable[Any] | None = None, active: Any = None,
                 first_party: Iterable[str] | None = None, stats: dict[str, Any] | None = None, *, enabled: bool = True,
                 description: str | None = None, first_party_source: str = "config", warning: str | None = None,
                 host_classes: dict[str, str] | None = None, os_noise: Iterable[str] = ("connectivitycheck.gstatic.com", "*.apple.com"),
                 trackers: Iterable[str] = (), clock: FakeClock | None = None, received_any: bool | None = None,
                 operator_session_started: bool | None = None) -> None:
        self.enabled = enabled
        self.description = description or "fake(시뮬레이션, mitmproxy 127.0.0.1:8080)"
        self.clock = clock or FakeClock()
        self.flows_list: list[Flow] = [_as_flow(f) for f in (flows or [])]
        self.sessions_list: list[CaptureSession] = [_as_session(s) for s in (sessions or [])]
        self.first_party: list[str] = list(first_party or ["*.demo.test"])
        self.first_party_source = first_party_source
        self.stats_override: dict[str, Any] = dict(stats or {})
        self.explicit_warning = warning
        self.host_classes: dict[str, str] = dict(host_classes or {})
        self.os_noise = list(os_noise)
        self.trackers = list(trackers)
        self.received_any = received_any
        self.operator_session_started = operator_session_started
        self.imports: list[ImportReport] = []
        self.calls: list[tuple[Any, ...]] = []
        self.bridge: Any = None
        self._stopped = asyncio.Event()
        self.active_id: str | None = None
        if active is not None:
            self.set_active(active)
        else:
            open_sessions = [s for s in self.sessions_list if s.ended is None]
            self.active_id = open_sessions[0].id if open_sessions else None

    # ------------------------------------------------------------------ 설정자
    def add_flow(self, flow: Any = None, **overrides: Any) -> Flow:
        f = _as_flow(flow) if flow is not None else make_flow(**overrides)
        self.flows_list.append(f)
        return f

    def add_session(self, session: Any = None, **overrides: Any) -> CaptureSession:
        s = _as_session(session) if session is not None else make_session(**overrides)
        self.sessions_list.append(s)
        return s

    def set_active(self, session: Any) -> None:
        if isinstance(session, CaptureSession):
            if session not in self.sessions_list:
                self.sessions_list.append(session)
            self.active_id = session.id
        else:
            self.active_id = str(session) if session else None

    def set_warning(self, warning: str | None) -> None:
        self.explicit_warning = warning

    # ------------------------------------------------------------------ 조회
    def _by_id(self, session_id: str | None) -> CaptureSession | None:
        return next((s for s in self.sessions_list if s.id == session_id), None)

    def active_session(self) -> CaptureSession | None:
        return self._by_id(self.active_id)

    def sessions(self) -> list[CaptureSession]:
        return list(self.sessions_list)

    def first_party_hosts(self) -> tuple[list[str], str]:
        return list(self.first_party), self.first_party_source if self.first_party else "none"

    def host_class(self, host: str) -> str:
        host = str(host or "").lower()
        if host in self.host_classes:
            return self.host_classes[host]
        if _match_host(host, self.first_party):
            return "first_party"
        if _match_host(host, self.trackers):
            return "tracker"
        if _match_host(host, self.os_noise):
            return "os_noise"
        if _IP_RX.match(host):
            return "ip_literal"
        return "unknown"

    def _in_session(self, flow: Flow, session: Any) -> bool:
        if session is None:
            return True
        if session == "unsessioned":
            return flow.session is None
        if isinstance(session, (list, tuple, set)):
            return flow.session in set(session)
        return flow.session == session

    def snapshot_for(self, session: Any = None, min_score: float = 0.6, include_os_noise: bool = False,
                     hosts: Iterable[str] | None = None) -> list[Flow]:
        """session=None 은 모든 플로우, 'unsessioned' 는 세션 없는 플로우, id 또는 id 목록은 해당 세션. 귀속 점수 < min_score 와
        os_noise 분류(include_os_noise=False)는 제외, hosts 가 있으면 호스트 패턴 일치만."""
        self.calls.append(("snapshot_for", session, min_score, include_os_noise, list(hosts) if hosts is not None else None))
        out: list[Flow] = []
        for flow in self.flows_list:
            if not self._in_session(flow, session):
                continue
            if float(flow.attribution.get("score") or 0.0) < min_score:
                continue
            if not include_os_noise and flow.host_class == "os_noise":
                continue
            if hosts is not None and not _match_host(flow.host, hosts):
                continue
            out.append(flow)
        return out

    def select_session(self, policy: str = "current", *, ca_trust: str | None = None, tls_floor_lowered: bool | None = None,
                       exclude_tweaks: Iterable[str] = ()) -> CaptureSession | None:
        """§6.2 규칙: ca_trust/tls_floor_lowered 가 주어지면 필드가 일치하고 tweaks 가 exclude_tweaks 와 겹치지 않는 가장 최근
        세션(활성·종료 무관); 아니면 current = 활성 세션, 없으면 가장 최근 종료 세션; latest = 가장 최근 종료 세션; 'cap-…' id 는 그
        세션; all/unsessioned 는 None."""
        excluded = set(exclude_tweaks or ())
        self.calls.append(("select_session", policy, ca_trust, tls_floor_lowered, tuple(sorted(excluded))))
        if ca_trust is not None or tls_floor_lowered is not None:
            candidates = [s for s in self.sessions_list
                          if (ca_trust is None or s.ca_trust == ca_trust)
                          and (tls_floor_lowered is None or bool(s.tls_floor_lowered) == bool(tls_floor_lowered))
                          and not (set(s.tweaks) & excluded)]
            if not candidates:
                return None
            return max(candidates, key=lambda s: (s.ended is None, s.ended or s.started, s.started))
        if policy in ("all", "unsessioned"):
            return None
        ended = [s for s in self.sessions_list if s.ended is not None and not (set(s.tweaks) & excluded)]
        latest_ended = max(ended, key=lambda s: (s.ended or "", s.started)) if ended else None
        if policy == "latest":
            return latest_ended
        if policy == "current":
            active = self.active_session()
            return active if active is not None else latest_ended
        return self._by_id(policy)

    def stats(self, session: Any = None) -> dict[str, Any]:
        """§6.2 stats() 모양 + unsessioned·warning (§6.6). stats_override 값이 계산값을 덮어쓴다."""
        flows = [f for f in self.flows_list if self._in_session(f, session)]
        by_kind: dict[str, int] = {}
        by_class: dict[str, int] = {}
        by_attr: dict[str, int] = {}
        sources: dict[str, int] = {}
        for f in flows:
            by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
            by_class[f.host_class] = by_class.get(f.host_class, 0) + 1
            level = str(f.attribution.get("level") or "weak")
            by_attr[level] = by_attr.get(level, 0) + 1
            tool = str(f.source.get("tool") or "unknown")
            sources[tool] = sources.get(tool, 0) + 1
        active = self.active_session()
        unsessioned = sum(1 for f in self.flows_list if f.session is None)
        warning = self.explicit_warning if self.explicit_warning is not None else (self.UNSESSIONED_WARNING if unsessioned and active is None else None)
        out: dict[str, Any] = {
            "enabled": self.enabled, "flows": len(flows), "in_memory": len(self.flows_list), "sessions": len(self.sessions_list),
            "active_session": active.to_dict() if active else None, "by_kind": by_kind, "by_class": by_class, "by_attribution": by_attr,
            "cleartext": sum(1 for f in flows if "cleartext" in f.tags or "ws_cleartext" in f.tags),
            "tls_legacy": sum(1 for f in flows if "tls_legacy" in f.tags),
            "handshake_failed_hosts": sorted({f.host for f in flows if f.kind == "tls_failed"}),
            "decrypted_first_party_hosts": sorted({f.host for f in flows if "decrypted" in f.tags and f.host_class in ("first_party", "app_static")}),
            "pii_flows": sum(1 for f in flows if "pii" in f.tags or f.markers), "token_in_url": sum(1 for f in flows if "token_in_url" in f.tags),
            "last_ts": max((f.ts for f in flows), default=None), "sources": sources, "imports": len(self.imports), "evicted": 0,
            "deduped": sum(max(0, f.count - 1) for f in flows), "invalid": 0, "watch_dir": None, "evidence_dir": "flows",
            "hosts": len({f.host for f in flows}), "tls_failed": by_kind.get("tls_failed", 0),
            "sensitive": sum(1 for f in flows if f.sensitive_hits or f.markers), "unsessioned": unsessioned, "warning": warning,
        }
        out.update(self.stats_override)
        return out

    def hosts(self, session: Any = None) -> list[dict[str, Any]]:
        """호스트 인벤토리 행 {host, class, count, decrypted, tls_failed, cleartext, sensitive, first_ts, last_ts} (REST /api/flows/hosts)."""
        rows: dict[str, dict[str, Any]] = {}
        for f in self.flows_list:
            if not self._in_session(f, session) or not f.host:
                continue
            row = rows.setdefault(f.host, {"host": f.host, "class": f.host_class, "count": 0, "decrypted": 0, "tls_failed": 0,
                                           "cleartext": 0, "sensitive": 0, "first_ts": f.ts, "last_ts": f.ts})
            row["count"] += f.count
            row["decrypted"] += 1 if "decrypted" in f.tags else 0
            row["tls_failed"] += 1 if f.kind == "tls_failed" else 0
            row["cleartext"] += 1 if ("cleartext" in f.tags or "ws_cleartext" in f.tags) else 0
            row["sensitive"] += 1 if (f.sensitive_hits or f.markers) else 0
            row["first_ts"] = min(row["first_ts"], f.ts)
            row["last_ts"] = max(row["last_ts"], f.ts)
        return sorted(rows.values(), key=lambda r: (r["class"] != "first_party", -r["count"], r["host"]))

    def status(self) -> dict[str, Any]:
        """엔진 snapshot()['traffic'] 과 engine_info()['traffic'] 에 실리는 사전: stats() + enabled/description."""
        out = self.stats()
        out["description"] = self.description
        return out

    def query(self, **filters: Any) -> tuple[int, list[dict[str, Any]]]:
        """필터 session, host(글롭), kind, scheme, status, tag, attr_min(점수), since, until, q(호스트·경로 부분 일치), limit=200,
        offset=0, order=desc|asc → (총 건수, flow_summary 목록)."""
        session = filters.get("session")
        rows = [f for f in self.flows_list if session is None or self._in_session(f, session)]
        if filters.get("host"):
            rows = [f for f in rows if _match_host(f.host, [filters["host"]])]
        for key in ("kind", "scheme"):
            if filters.get(key):
                rows = [f for f in rows if (f.kind if key == "kind" else (f.request or {}).get("scheme")) == filters[key]]
        if filters.get("status") is not None:
            rows = [f for f in rows if (f.response or {}).get("status") == int(filters["status"])]
        if filters.get("tag"):
            rows = [f for f in rows if filters["tag"] in f.tags]
        if filters.get("attr_min") is not None:
            rows = [f for f in rows if float(f.attribution.get("score") or 0) >= float(filters["attr_min"])]
        if filters.get("since") is not None:
            rows = [f for f in rows if f.ts >= float(filters["since"])]
        if filters.get("until") is not None:
            rows = [f for f in rows if f.ts <= float(filters["until"])]
        if filters.get("q"):
            needle = str(filters["q"]).lower()
            rows = [f for f in rows if needle in f.host.lower() or needle in str((f.request or {}).get("path") or "").lower()]
        rows.sort(key=lambda f: f.ts, reverse=(filters.get("order", "desc") != "asc"))
        total = len(rows)
        offset = int(filters.get("offset") or 0)
        limit = min(int(filters.get("limit") or 200), 500)
        return total, [flow_summary(f) for f in rows[offset:offset + limit]]

    def get(self, flow_id: str, body: str = "preview") -> Flow | None:
        return next((f for f in self.flows_list if f.id == flow_id), None)

    def end_active_session(self, reason: str) -> CaptureSession | None:
        self.calls.append(("end_active_session", reason))
        active = self.active_session()
        if active is None:
            return None
        active.ended = self.clock.now_iso()
        active.ended_reason = reason
        self.active_id = None
        return active

    def reset_item(self, item_id: str) -> None:
        self.calls.append(("reset_item", item_id))

    # ------------------------------------------------------------------ 비동기 프로토콜
    async def run(self, bridge: Any) -> None:
        self.bridge = bridge
        self.calls.append(("run", bridge))
        self._stopped = asyncio.Event()
        try:
            await self._stopped.wait()
        except asyncio.CancelledError:
            self.calls.append(("run-cancelled",))
            raise
        self.calls.append(("run-done",))

    async def stop(self) -> None:
        self.calls.append(("stop",))
        self._stopped.set()

    async def on_device(self, connected: bool) -> None:
        self.calls.append(("on_device", bool(connected)))

    async def ingest(self, events: list[dict[str, Any]], *, session: str | None = None, source_ip: str | None = None) -> IngestReport:
        """봉투 검사만 흉내: dict 가 아니거나 event/id 가 없는 원소는 거부."""
        self.calls.append(("ingest", len(events), session, source_ip))
        rejected = [{"index": i, "reason": "event 또는 id 없음"} for i, e in enumerate(events)
                    if not isinstance(e, dict) or not e.get("event") or not e.get("id")]
        accepted = len(events) - len(rejected)
        self.received_any = self.received_any or accepted > 0
        return IngestReport(accepted=accepted, rejected=rejected, session=session or self.active_id)

    async def import_file(self, path: str, *, kind: str | None = None, session: str | None = None,
                          responses: str | None = None) -> ImportReport:
        self.calls.append(("import_file", str(path), kind, session, responses))
        report = ImportReport(kind=kind or "har", file=str(path), file_sha256=hashlib.sha256(str(path).encode()).hexdigest(),
                              imported=0, merged=0, skipped=0, invalid=0, elapsed_s=0.0, notes=[])
        self.imports.append(report)
        return report

    async def session_action(self, action: str, **fields: Any) -> dict[str, Any]:
        """start|stop|update|mark|resume 의 단순 구현 (CaptureSession.to_dict() 반환; 알 수 없는 action 은 ValueError)."""
        self.calls.append(("session_action", action, dict(fields)))
        if action == "start":
            active = self.active_session()
            if active is not None:
                if not active.auto:
                    raise ValueError(f"진행 중인 캡처 세션 {active.id} → 먼저 종료")
                self.end_active_session("replaced")
            sess = make_session(id=fields.get("id") or f"cap-{len(self.sessions_list) + 1:04d}", name=fields.get("name") or "세션",
                                started=self.clock.now_iso(), ca_trust=fields.get("ca_trust") or "unknown",
                                tls_floor_lowered=bool(fields.get("tls_floor_lowered", False)), tweaks=list(fields.get("tweaks") or []),
                                notes=str(fields.get("notes") or ""), auto=bool(fields.get("auto", False)))
            self.sessions_list.append(sess)
            self.active_id = sess.id
            self.operator_session_started = True
            return sess.to_dict()
        if action == "stop":
            ended = self.end_active_session("operator")
            if ended is None:
                raise ValueError("진행 중인 캡처 세션 없음")
            return ended.to_dict()
        if action in ("update", "mark", "resume"):
            target = self._by_id(fields.get("id")) if fields.get("id") else self.active_session()
            if target is None:
                raise KeyError(f"알 수 없는 캡처 세션: {fields.get('id')}")
            if action == "resume":
                if self.active_session() is not None and self.active_id != target.id:
                    raise ValueError(f"진행 중인 캡처 세션 {self.active_id} → 먼저 종료")
                target.ended, target.ended_reason = None, None
                self.active_id = target.id
            elif action == "mark":
                marker = fields.get("marker") or {}
                target.markers.append({"kind": marker.get("kind", "phase"), "label": marker.get("label"), "ts": marker.get("ts") or self.clock.now_iso()})
            else:
                for key in ("name", "ca_trust", "tls_floor_lowered", "notes", "tweaks"):
                    if fields.get(key) is not None:
                        setattr(target, key, list(fields[key]) if key == "tweaks" else fields[key])
            return target.to_dict()
        raise ValueError(f"알 수 없는 action: {action}")

    def calls_named(self, name: str) -> list[tuple[Any, ...]]:
        return [c for c in self.calls if c and c[0] == name]


__all__ = ["FakeHooksService", "FakeFlowService", "FakeClock", "make_flow", "make_session", "make_hook_event", "make_body", "make_script",
           "HookEvent", "BufferSnapshot", "SessionSignals", "LintIssue", "LintResult", "Flow", "CaptureSession", "IngestReport",
           "ImportReport", "flow_summary", "STATE_KO", "SCRIPT_STATE_KO", "SCRIPT_MODE_KO", "ORIGIN_KO", "KIND_KO", "HOST_CLASS_KO",
           "ATTRIBUTION_KO", "CA_TRUST_KO"]
