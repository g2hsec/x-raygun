"""프록시 트래픽 서비스 (DESIGN §6.3/§6.5/§6.6): 수집·가져오기·감시·세션·귀속·엔진 트리거·WS 발행.

- ingest(events): 봉투만 검사해 asyncio.Queue(1000)에 배치를 넣는다. _ingest_worker 가 배치 전체의 정규화·마스킹·분류·귀속·본문 파일
  기록을 asyncio.to_thread 한 번으로 수행하고(이벤트 루프 미차단), 저장소 적재·트리거·WS 행은 루프에서 처리한다.
- import_file(path): 파서·마스킹을 스레드에서 수행하고 200건 단위로 루프에 넘긴다 (IMPORT_TIMEOUT_S 상한, 초과 시 부분 결과 유지).
- 감시 디렉터리: watchfiles(없으면 15초 mtime 폴링)로 변경을 감지하고 3초 정지 후 가져온다. imports.json 의 (크기, mtime, sha256)로
  재가져오기를 막고 Burp 로그·자라는 .mitm 은 바이트 오프셋부터 이어 읽는다.
- 세션: auto_session 이면 run() 시 '자동 시작' 세션을 연다. session_action(start|stop|update|mark|resume), end_active_session(reason).
- 트리거 표(§6.6): 귀속 플로우의 태그별 (항목, 스펙)을 5초 모아 bridge.trigger_checks(by="flow"); 세션 종료는 by="flow-end".
- WS: {"type": "flows", "added" (≤ 50), "stats"} 를 500 ms 단위로 묶어 발행한다. 서비스 로그는 category="flow".
- 귀속 상향 근거 (flows.attribution, 수준을 낮추지 않음): ① 소켓 소유자 UID — 캡처 세션 중 비루프백 클라이언트 플로우가 들어오면 adb 로
  /proc/net/tcp·tcp6(+ boot_id, 같은 명령)과 pm list packages -U 를 읽어(1초 간격, 플로우당 최대 3회) 클라이언트 소스 포트와 맞춘다
  (traffic.uid_lookup, Android). uid 표·소켓 관측은 기기 단위라 boot_id 가 바뀌거나 재연결 뒤 식별 값을 확인할 수 없으면 비운다.
  ② WireGuard 앱별 터널 — transport: wireguard + traffic.wireguard_apps 선언 + Android 대상이면 피어 주소(traffic.wireguard_peer)에서 온
  플로우 (iOS WireGuard 앱은 앱별 터널 미지원 → 미적용). 소켓 조회가 가능하면 조회 결과가 나올 때까지 상향을 미루고 소유자가 다른 앱이면
  올리지 않는다. ③ 후킹 접속 조인 — network_apis_* 의 url·connect 관측을 후킹 서비스 메모리 버퍼(set_hook_events 로 연결한 조회 함수,
  없으면 브리지 hook_events()) 또는 증적 jsonl (evidence_dir/hooks/<후킹 세션>/network_apis_<플랫폼>.jsonl, 병합 count 줄 포함; 반복 관측은
  count 줄이 기록될 때의 마지막 시각만 보이므로 일부만 조인)에서 읽어 호스트·시각 창으로 맞춘다. 늦게 도착한 근거는 해당 시각 창의 저장
  플로우를 다시 귀속하고(FlowStore.upgrade_attribution, jsonl 재기록), 임계를 넘은 플로우는 트리거 표를 다시 탄다. 조회를 기다리며 보류한
  상향은 대기 만료·밀려남·stop() 때 적용하고, 재시작 때 기록된 근거로 다시 계산한다 (reapply).

이 모듈은 xraygun.engine 을 import 하지 않는다 (EngineBridge 덕 타이핑).
"""
from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import inspect
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from .. import savefile
from .attribution import HOOK_JOIN_SCRIPTS, HOOK_JOIN_WINDOW_S, Attributor, HookActivityFeed, is_loopback_ip
from .hosts import TrackerList, classify_host, match_host, normalize_host
from .masking import PIN_BYPASS_GLOBS, derive_and_mask
from .model import (ATTRIBUTION_KO, CA_TRUST_KO, CA_TRUST_VALUES, IMPORT_KIND_KO, UNSESSIONED_WARNING, CaptureSession,
                    Flow, ImportFileError, ImportReport, IngestQueueFull, IngestReport, SessionNotFound, SessionRequestError, flow_summary,
                    iso, parse_iso)
from .parsers import (BURP_LOG_NOTE, BURP_XML_HTTP2_NOTE, IMPORT_KINDS, IMPORT_PATTERNS, IMPORT_TIMEOUT_S, ImportRejected,
                      ImportTooLarge, ImportUnavailable, detect_kind, envelope_error, is_invalid_entry, iter_import, normalize_event)
from .store import FIRST_PARTY_CLASSES, FlowStore

INGEST_QUEUE_MAX = 1000
WS_BATCH_LIMIT = 50
WS_INTERVAL_S = 0.5
TRIGGER_DEBOUNCE_S = 5.0
TICK_S = 0.25
IMPORT_BATCH = 200
APPEND_SLICE = 100
WATCH_QUIET_S = 3.0
WATCH_POLL_S = 15.0
WARN_INTERVAL_S = 300.0
STATIC_REFRESH_S = 10.0
SAMPLER_INTERVAL_S = 1.0
SKEW_WARN_MS = 2000
SLOW_IMPORT_S = 30.0
STOP_DRAIN_S = 5.0
BYPASS_INTERVALS_KEEP = 500
AUTO_SESSION_NAME = "자동 시작"
QUEUE_FULL = "수집 대기열 포화 → 애드온 배치 간격 증가"
IMPORT_SCOPE_ERROR = "가져오기 경로 허용 범위 밖 → traffic.import_dirs·프로젝트·증적 디렉터리만 허용"
IMPORT_MISSING = "가져오기 파일 없음: {path}"
IMPORT_UNKNOWN = "알 수 없는 형식: {path}"
IMPORT_TIMEOUT_NOTE = "가져오기 시간 초과 ({s}초) → 파일 분할"
IMPORT_SLOW_NOTE = "가져오기 {file} {s}초 소요"
IMPORT_LOG = "트래픽 가져오기: {file} → {imported}건 ({assigned}중복 {merged}, 거부 {invalid})"
IMPORT_INVALID_NOTE = "해석 실패 항목 {n}건 → 나머지 항목 계속 가져오기 (첫 실패 {reason})"
# {session} 은 실제 세션 id (활성 세션, 없으면 최근 세션), 세션이 하나도 없으면 IMPORT_SESSION_ID_FALLBACK (E2E-08: 자리표시자 cap-… 금지)
IMPORT_UNSESSIONED_HINT = " → 모든 세션 창 밖 플로우는 미세션 보관 (현재 단계의 CA 신뢰 상태와 무관), 세션 지정 가져오기는 --session {session}"
IMPORT_SESSION_ID_FALLBACK = "ID (캡처 세션 없음 → xraygun flows session start 후 id 지정, 목록은 xraygun flows session status)"
IMPORT_DUPLICATE_NOTE = ("같은 내용(sha256 일치)의 파일 이미 가져옴: {file} ({ts}) → 건너뜀 (플로우 중복 계수 방지, 다시 가져오려면 "
                         "xraygun flows import --force 또는 REST 본문 force: true)")
IMPORT_DUPLICATE_SESSION_HINT = ", 세션 없는 기록을 세션에 넣으려면 --session {session}"
# 세션을 지정해 같은 파일을 다시 가져오면 건너뛰지 않고 세션 없는 기록만 그 세션에 넣는다
IMPORT_ASSIGN_NOTE = "같은 내용(sha256 일치)의 파일 이미 가져옴: {file} ({ts}) → {result} (이미 있는 기록의 건수는 다시 세지 않음)"
IMPORT_KEPT_NOTE = "이미 다른 캡처 세션에 있는 기록 {n}건 → 세션을 바꾸지 않음"
IMPORT_KIND_MISMATCH = "형식 불일치: --kind {kind} 지정, 파일 판별 결과 {detected_ko} → --kind 생략(자동 판별) 또는 --kind {detected}"
RESUME_ID_HINT = "resume 은 id 필요 → xraygun flows session resume {id} (종료 세션: {ids})"
RESUME_NO_SESSION_HINT = "resume 은 id 필요, 종료된 캡처 세션 없음 → xraygun flows session status 로 확인"
TRUST_MISMATCH_LOG = ("캡처 세션 {id} 플로우 {n}건은 다른 CA 신뢰 상태에서 수락({desc}) → ca_trust={new} 판정에서 제외 "
                      "(같은 단계 플로우면 flows session update --ca-trust {new} --retag 로 재지정)")
SKEW_LOG = "기기·호스트 시각 차이 {s}초 → 귀속 창 보정 적용"
CA_AUTO_REJECT = "ca_trust auto 는 CLI 가 xraygun ca check 결과로 해석 → system|user|none|unknown 지정"
SAMPLER_IOS_NOTE = "iOS 전면 앱 샘플링은 후킹 서비스 연동 필요 → traffic.foreground_sampler 미적용 (호스트 분류·세션 신호로 귀속)"
SAMPLER_FAIL_LOG = "전면 앱 샘플링 실패: {err} → 샘플링 중지 (귀속은 세션·호스트 신호로 계속)"
# 귀속 상향 근거 (소켓 소유자 UID · WireGuard 앱별 터널 · 후킹 접속 조인)
UID_LOOKUP_INTERVAL_S = 1.0          # /proc/net/tcp 조회 최소 간격 (대기 플로우가 있을 때만)
UID_ATTEMPTS = 3                     # 플로우당 조회 시도 (연결이 닫히면 행이 사라지므로 짧게)
UID_PENDING_TTL_S = 15.0
UID_PENDING_MAX = 2000
UID_RETRY_S = 30.0                   # 조회 실패 뒤 다시 시도하기까지 (기기 재연결 시 즉시 재개)
UID_PACKAGES_REFRESH_S = 30.0        # 모르는 앱 uid 가 보일 때 pm list packages -U 재조회 최소 간격 (uid 별 첫 확인은 즉시)
UID_PACKAGES_RETRY_S = 5.0           # 패키지 표를 한 번도 얻지 못했을 때의 재조회 간격 (그동안 소유자 판단 보류)
UID_PACKAGES_MAX_AGE_S = 300.0       # 조회 중인 패키지 표의 최대 사용 시간 (앱 삭제·설치로 재사용된 uid 반영)
HOOK_POLL_S = 0.5                    # 후킹 메모리 버퍼 폴링 (브리지 hook_events)
HOOK_TAIL_POLL_S = 1.0               # 후킹 증적 jsonl 이어 읽기
HOOK_TAIL_READ_MAX = 1024 * 1024     # 한 번에 읽는 jsonl 바이트 상한 (나머지는 다음 폴링)
REJOIN_LIMIT = 500                   # 늦은 근거 1회에 다시 귀속하는 저장 플로우 상한
_HOOK_SESSION_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
_PROXY_MODES = ("regular", "transparent", "socks5", "reverse", "upstream", "wireguard", "local", "tun", "dns")
UID_FAIL_LOG = "소켓 소유자 조회 실패: {err} → UID 귀속 {s}초 중지 (세션·호스트 신호로 계속)"
UID_DENIED_LOG = "소켓 소유자 조회 실패: {err} ({s}초 뒤 재확인, 세션·호스트 신호로 계속)"   # 사유가 판단(→)을 이미 담을 때
UID_PACKAGES_LOG = "UID 패키지 표 조회 실패 (pm list packages -U·dumpsys package 응답 없음) → 소켓 소유자 판단 보류, {s}초 뒤 재조회"
UID_FIRST_LOG = "소켓 소유자 UID 귀속 적용: uid {uid} ({pkg}) 연결 일치 → 귀속 {level}"
UID_OTHER_LOG = "소켓 소유자 UID 불일치: 클라이언트 포트 {port} 소유 uid {uid} ({pkg}) → 대상 앱 외 연결, 귀속 수준 유지 (근거만 기록)"
UID_UNKNOWN_LOG = "소켓 소유자 UID 미확인: 클라이언트 포트 {port} 소유 uid {uid} (설치 패키지 표에 없음) → 대상 앱 근거 아님, 귀속 수준 유지 (근거만 기록)"
UID_DEVICE_RESET_LOG = "기기 식별 값(boot_id) {why} → 소켓 소유자 UID 표·소켓 관측 초기화, 조회 대기 플로우 {n}건 해제"
UID_DEVICE_CHANGED = "변경 감지 (다른 기기 연결 또는 재부팅)"
UID_DEVICE_UNVERIFIED = "재연결 후 확인 불가"
WG_SETUP_LOG = "WireGuard 앱별 터널 귀속: 피어 {peer}, 포함 앱 {apps} → {result}"
WG_APP_RESULT = "대상 앱 단독, 터널 플로우 귀속 확정"
WG_SHARED_RESULT = "대상 앱 외 앱 포함, 귀속 상향 없음 (근거만 기록)"
WG_MISSING_RESULT = "대상 앱 {app} 미포함, 귀속 상향 없음 (근거만 기록)"
WG_IOS_LOG = "iOS WireGuard 앱은 앱별 터널(Included Applications) 미지원 → traffic.wireguard_apps 미적용, 터널 플로우 귀속 상향 없음"
WG_CONTRADICTED_LOG = ("WireGuard 선언과 소켓 소유자 불일치: 터널 클라이언트 포트 {port} 소유 uid {uid} ({pkg}) → WireGuard 선언 귀속 상향 미적용 "
                       "(WireGuard 앱 Included Applications 설정 확인)")
HOOK_JOIN_LOG = "후킹 접속 조인 귀속 적용: {script} {target} (±{w}초) → 귀속 높음"
TWEAK_GLOBS: tuple[str, ...] = ("ssl-kill-switch", "trust-user-certs-module")
PINNING_ITEMS = ("NETWORK-04", "NETWORK-05", "NETWORK-06")
PINNING_TRIGGERS: tuple[tuple[str, str], ...] = tuple((item, "flow.pinning") for item in PINNING_ITEMS)
HOSTS_TRIGGERS: tuple[tuple[str, str], ...] = (("PRIVACY-07", "flow.hosts"), ("PRIVACY-10", "flow.hosts"), ("PRIVACY-14", "flow.hosts"),
                                               ("CODE-09", "flow.hosts"))
# §6.6 플로우 → 엔진 트리거 표 (태그 → (항목, 스펙)). 1차 도메인 피닝·신규 호스트·추적 분류는 코드에서 별도 판단
TRIGGER_TABLE: tuple[tuple[frozenset[str], tuple[tuple[str, str], ...]], ...] = (
    (frozenset({"cleartext", "ws_cleartext"}), (("NETWORK-03", "flow.cleartext"), ("NETWORK-01", "flow.cleartext"), ("NETWORK-02", "flow.cleartext"))),
    (frozenset({"token_in_url", "jwt_alg_none", "jwt_no_exp", "basic_auth", "cookie_insecure", "cookie_nohttponly", "cookie_nosamesite",
                "no_store_missing"}), (("AUTH-02", "flow.session"), ("AUTH-08", "flow.session"))),
    (frozenset({"marker", "pii"}), (("PRIVACY-09", "flow.sensitive"), ("PRIVACY-04", "flow.sensitive"), ("RESILIENCE-14", "flow.sensitive"))),
    (frozenset({"tls_legacy", "weak_cipher"}), (("NETWORK-03", "flow.tls"),)),
    (frozenset({"version_check"}), (("CODE-04", "flow.update"),)),
    (frozenset({"consent_before"}), HOSTS_TRIGGERS),
)
TRANSPORT_LABELS = {"usb": "USB(adb reverse)", "wifi": "Wi-Fi 프록시", "wireguard": "WireGuard 터널", "manual": "수동"}
STATIC_NOISE_HOSTS: tuple[str, ...] = (
    "schemas.android.com", "www.w3.org", "w3.org", "xmlpull.org", "ns.adobe.com", "www.apple.com", "apple.com", "localhost", "example.com",
    "www.example.com", "schemas.xmlsoap.org", "xml.org", "www.xml.org", "purl.org", "json-schema.org", "www.googleapis.com/auth",
)
_URL_HOST_RX = re.compile(r"\b(?:https?|wss?)://([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})")
_DOMAIN_TOKEN_RX = re.compile(r"(?:domain|도메인)[^A-Za-z0-9*]{0,12}([A-Za-z0-9*][A-Za-z0-9.*-]*\.[A-Za-z]{2,})", re.I)
_RESUMED_RX = re.compile(r"(?:topResumedActivity|mResumedActivity|ResumedActivity)\s*[=:]\s*ActivityRecord\{[^}]*?\s(?:u\d+\s+)?"
                         r"([A-Za-z][\w.]*)/")


class _SystemClock:
    def now(self) -> float:
        return time.time()

    def monotonic(self) -> float:
        return time.monotonic()


def _load_watchfiles() -> Any:
    try:
        import watchfiles  # type: ignore[import-not-found]
    except ImportError:
        return None
    return watchfiles


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _detect_kind_or_none(path: Path) -> str | None:
    """detect_kind 가 판별하지 못하는 파일(ValueError)은 None: 명시 kind 를 그대로 믿는다 (Burp 로그 등 판별 불가 형식)."""
    try:
        return detect_kind(path)
    except ValueError:
        return None


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fo:
        for chunk in iter(lambda: fo.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _import_session_hint(ctx: dict[str, Any]) -> str:
    """가져오기 주석의 --session 안내 값: 활성 세션 id, 없으면 가장 최근에 시작한 세션 id, 세션이 없으면 IMPORT_SESSION_ID_FALLBACK."""
    active = ctx.get("active")
    if active:
        return str(active)
    sessions = ctx.get("sessions") or {}
    if sessions:
        latest = max(sessions.items(), key=lambda kv: (float((kv[1] or {}).get("start") or 0.0), str(kv[0])))
        return str(latest[0])
    return IMPORT_SESSION_ID_FALLBACK


def _shift_times(fd: dict[str, Any], delta: float) -> dict[str, Any]:
    """정규화 사전의 시각(ts, ts_end, error.ts)을 delta 초만큼 옮긴 사본."""
    out = dict(fd)
    for key in ("ts", "ts_end"):
        if isinstance(out.get(key), (int, float)) and out.get(key):
            out[key] = float(out[key]) + delta
    if isinstance(out.get("error"), dict) and isinstance(out["error"].get("ts"), (int, float)):
        out["error"] = dict(out["error"], ts=float(out["error"]["ts"]) + delta)
    return out


def pin_bypass_name(name: str) -> bool:
    """D1: 피닝 판정을 보류시키는 우회 스크립트 이름 (대소문자 무시 fnmatch: bypass_pinning_*, *unpinning*, *pinning*, *ssl*)."""
    low = str(name or "").lower()
    return any(fnmatch.fnmatchcase(low, pattern) for pattern in PIN_BYPASS_GLOBS)


def parse_foreground(dumpsys: str) -> str | None:
    """`dumpsys activity activities` 출력 → 전면(resumed) 패키지명 (없으면 None)."""
    m = _RESUMED_RX.search(dumpsys or "")
    return m.group(1) if m else None


class FlowService:
    """§6.2–§6.6 트래픽 서비스. 엔진 프로토콜: enabled, description, run(bridge), stop(), on_device(connected), reset_item, status,
    end_active_session. 플러그인 대면 동기 메서드(snapshot_for/select_session/stats/hosts/active_session/sessions/host_class/
    first_party_hosts/get/query)는 워커 스레드에서 불러도 안전하다."""

    enabled = True

    def __init__(self, target: Any, config: Any, *, evidence_dir: str | os.PathLike[str] | None = None,
                 project_dir: str | os.PathLike[str] | None = None, clock: Any = None, store: FlowStore | None = None,
                 attributor: Attributor | None = None, adb: Any = None, description: str | None = None,
                 tick_interval: float = TICK_S, watch_poll_interval: float = WATCH_POLL_S,
                 hook_events: Callable[..., Any] | None = None) -> None:
        self.target = target
        self.config = config
        self.platform = str(getattr(target, "platform", "android") or "android")
        self.evidence_dir = str(evidence_dir) if evidence_dir else (getattr(target, "evidence_dir", None) or None)
        self.project_dir = str(project_dir) if project_dir else None
        self.clock = clock or _SystemClock()
        self.store = store or FlowStore(self.evidence_dir, max_flows=config.max_flows, persist=config.persist,
                                        bodies_max_mb=config.bodies_max_mb, clock=self.clock, log=self._store_log)
        self.attributor = attributor or Attributor(app=str(getattr(target, "package", "") or ""), listener=config.proxy_listen,
                                                   ignore_hosts=list(config.ignore_hosts))
        self.description = description or self._describe()
        self.tick_interval = float(tick_interval)
        self.watch_poll_interval = float(watch_poll_interval)
        self.import_timeout = float(IMPORT_TIMEOUT_S)
        self.adb = adb
        self.bridge: Any = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.device_connected = True
        self.logs: list[tuple[str, str]] = []
        self._tracker: TrackerList = TrackerList()
        self._tracker_error: str | None = None
        self._queue: asyncio.Queue | None = None
        self._stop_event: asyncio.Event | None = None
        self._watch_stop: asyncio.Event | None = None
        self._tasks: set[asyncio.Task] = set()
        self._loops: set[asyncio.Task] = set()
        self._started = False
        self._stopping = False
        self._stopped = False
        self._received_any = False
        self._operator_session = False
        self._unsessioned_seen = False
        self._pending_rows: list[dict[str, Any]] = []
        self._last_ws = self.clock.monotonic()
        self._pending_triggers: dict[str, dict[str, Any]] = {}
        self._session_hosts: dict[str, set[str]] = {}
        self._bypass_open: dict[str, float] = {}
        self._bypass_intervals: list[tuple[float, float | None, str]] = []
        self._skew_warned = False
        self._last_warning_log: float | None = None
        self._static_hosts: tuple[str, ...] = ()
        self._declared_domains: list[str] | None = None
        self._last_static = -1e9
        self._flushing = False
        self._flush_failing = False                       # 저장 실패를 이미 알렸는지. 다시 저장되면 푼다
        self._import_locks: dict[str, asyncio.Lock] = {}  # 파일 sha256 → 가져오는 동안의 잠금
        self._watch_state: dict[str, tuple[int, int, float]] = {}
        self._watch_busy = False
        self._watch_dirty = True
        self._last_watch_scan = -1e9
        self._watch_logged: set[str] = set()
        self._sampler_busy = False
        self._last_sample = -1e9
        self._sampler_failed = False
        self._once: set[str] = set()
        self._spec_cache: tuple[float, dict[str, set[str]]] | None = None
        # 귀속 상향 근거 상태: 소켓 소유자 UID 대기 플로우·조회 경로, 후킹 접속 기록 원천(memory|evidence)·jsonl 이어 읽기 위치, 근거별 적용 수
        self._hook_feed = HookActivityFeed(self.attributor)
        self._hook_events_fn: Callable[..., Any] | None = hook_events if callable(hook_events) else None
        self._hook_source = "none"
        self._hook_session: str | None = None
        self._hook_tail: dict[str, int] = {}
        self._hook_tail_busy = False
        self._last_hook_poll = -1e9
        self._uid_pending: dict[str, list[float]] = {}          # flow id → [등록 monotonic, 시도 수]
        self._uid_busy = False
        self._last_uid = -1e9
        self._uid_access: str | None = None
        self._uid_retry_at = -1e9
        self._uid_error: str | None = None
        self._uid_packages_at = -1e9
        self._uid_boot: str | None = None                       # 마지막 소켓 조회의 기기 boot_id (기기 단위 상태의 열쇠)
        self._uid_verify = False                                # 재연결 뒤 다음 조회에서 기기 식별 값 확인
        self._uid_reconnect_at = -1e9                           # 마지막 재연결 시각 (단조): 그 전에 등록된 대기 플로우는 이전 기기 연결
        self._uid_identity_at = -1e9                            # 현재 기기 식별 값을 마지막으로 확인한 조회의 시작 시각 (단조)
        self._uid_refresh_tried: set[int] = set()               # 패키지 표 즉시 재조회를 이미 한 uid (조회 워커 전용)
        self._attr_counts: dict[str, int] = {"uid": 0, "wireguard": 0, "hook": 0}
        self._configure_wireguard()
        self._load_tracker()

    # ------------------------------------------------------------------ 표시·로그
    def _describe(self) -> str:
        transport = TRANSPORT_LABELS.get(str(self.config.transport), str(self.config.transport))
        return f"{self.config.proxy_tool} {self.config.proxy_listen} · {transport}"

    def _wireguard_declared(self) -> bool:
        """transport: wireguard 이고 traffic.wireguard_apps 가 있는지 (플랫폼 무관, 선언 여부)."""
        apps = [str(a) for a in (getattr(self.config, "wireguard_apps", None) or []) if str(a).strip()]
        return str(getattr(self.config, "transport", "")) == "wireguard" and bool(apps)

    def _configure_wireguard(self) -> None:
        """transport: wireguard + traffic.wireguard_apps + Android 대상이면 Attributor 에 피어·포함 앱 선언을 넘긴다. iOS WireGuard 앱은 앱별
        터널(Included Applications)이 없어 모든 앱이 같은 터널로 오므로 선언을 쓰지 않는다 (시작 로그 1줄). 그 밖에는 근거 미사용."""
        if self._wireguard_declared() and self.platform == "android":
            apps = [str(a) for a in (getattr(self.config, "wireguard_apps", None) or []) if str(a).strip()]
            self.attributor.set_wireguard(getattr(self.config, "wireguard_peer", None) or "10.0.0.1", apps)
        else:
            self.attributor.set_wireguard(None, ())

    def set_hook_events(self, fn: Callable[..., Any] | None) -> None:
        """후킹 서비스 메모리 버퍼 조회 함수 연결 (HookService.events 와 같은 서명: scripts, since_seq, *, kinds, limit). 연결하면 후킹 접속 조인이
        증적 jsonl 대신 버퍼를 0.5초마다 읽어 병합 관측의 매 발생 시각을 본다 (CLI 엔진 구성이 연결). None 이면 연결 해제."""
        self._hook_events_fn = fn if callable(fn) else None

    def _uid_lookup_enabled(self) -> bool:
        return bool(getattr(self.config, "uid_lookup", True)) and self.platform == "android"

    def _load_tracker(self) -> None:
        path = getattr(self.config, "tracker_list", None)
        if not path:
            return
        try:
            self._tracker = TrackerList.load(path)
        except (OSError, ValueError) as e:
            self._tracker_error = f"추적 목록 읽기 실패: {path} ({e})"

    def _store_log(self, msg: str, level: str = "info") -> None:
        self._call_on_loop(self._log, msg, level)

    def _log(self, msg: str, level: str = "info") -> None:
        self.logs.append((level, msg))
        if len(self.logs) > 500:
            del self.logs[:-500]
        bridge = self.bridge
        fn = getattr(bridge, "log", None) if bridge is not None else None
        if not callable(fn):
            return
        try:
            res = fn(msg, level, None, "flow")
        except TypeError:
            res = fn(msg, level)
        if inspect.isawaitable(res):
            self._spawn(res)

    def _log_once(self, key: str, msg: str, level: str = "info") -> None:
        if key in self._once:
            return
        self._once.add(key)
        self._log(msg, level)

    def _spawn(self, coro: Any, *, loop_task: bool = False) -> asyncio.Task | None:
        loop = self.loop
        if loop is None or loop.is_closed():
            if inspect.iscoroutine(coro):
                coro.close()
            return None
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is not loop:
            asyncio.run_coroutine_threadsafe(coro, loop)
            return None
        task = loop.create_task(coro)
        target = self._loops if loop_task else self._tasks
        target.add(task)
        task.add_done_callback(target.discard)
        return task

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

    def _publish(self, event: dict[str, Any]) -> None:
        bridge = self.bridge
        fn = getattr(bridge, "publish", None) if bridge is not None else None
        if not callable(fn):
            return
        try:
            res = fn(event)
        except Exception:  # noqa: BLE001 - 발행 실패는 수집에 영향 없음
            return
        if inspect.isawaitable(res):
            self._spawn(res)

    def _bridge_call(self, name: str, default: Any = None) -> Any:
        fn = getattr(self.bridge, name, None) if self.bridge is not None else None
        if not callable(fn):
            return default
        try:
            return fn()
        except Exception:  # noqa: BLE001
            return default

    # ------------------------------------------------------------------ 상태 플래그
    @property
    def received_any(self) -> bool:
        """이 서버 수명 안에 플로우를 한 건이라도 받았는지 (실시간·가져오기·시뮬레이션; jsonl 복원은 제외)."""
        return self._received_any

    @property
    def restored_any(self) -> bool:
        """저장된 플로우 가운데 점검 대상의 캡처 세션에 속한 것이 있는지 (다른 앱·기기·빌드의 세션과 미세션 플로우는 제외)."""
        ids = [s.id for s in self.target_sessions() if not self._other_build(s)]
        return bool(ids) and self.store.stats(ids)["flows"] > 0

    @property
    def operator_session_started(self) -> bool:
        """점검자가 이 서버 수명 안에 캡처 세션을 시작·재개했는지 (자동 세션 제외)."""
        return self._operator_session

    # ------------------------------------------------------------------ 1차 도메인·분류
    def first_party_hosts(self) -> tuple[list[str], str]:
        """(1차 도메인 패턴, 출처): traffic.first_party_hosts → target.api_hosts → 정적 점검 결과에서 수집한 호스트 → 없음."""
        configured = [h for h in (self.config.first_party_hosts or []) if str(h).strip()]
        if configured:
            return list(configured), "config"
        api_hosts = [h for h in (getattr(self.target, "api_hosts", None) or []) if str(h).strip()]
        if api_hosts:
            return list(api_hosts), "api_hosts"
        if self._static_hosts:
            return list(self._static_hosts), "static"
        return [], "none"

    def _first_party_patterns(self) -> list[str]:
        patterns, source = self.first_party_hosts()
        return patterns if source in ("config", "api_hosts") else []

    def classify(self, host: str) -> tuple[str, str]:
        """호스트 → (HOST_CLASSES 분류, first_party_source)."""
        first_party = self._first_party_patterns()
        cls = classify_host(host, first_party, self._tracker, app_static=self._static_hosts, ignore_hosts=self.config.ignore_hosts)
        if cls == "first_party":
            return cls, self.first_party_hosts()[1]
        if cls == "app_static":
            return cls, "static"
        return cls, "none"

    def host_class(self, host: str) -> str:
        return self.classify(host)[0]

    def trackers(self) -> TrackerList | None:
        """traffic.tracker_list 로 읽은 추적 목록 (없거나 읽기 실패면 None)."""
        return self._tracker if self._tracker else None

    def declared_tracking_domains(self) -> list[str] | None:
        """ios.privacy_manifest 결과의 NSPrivacyTrackingDomains (결과가 없으면 None)."""
        return list(self._declared_domains) if self._declared_domains is not None else None

    def import_allowed(self, path: str | os.PathLike[str]) -> bool:
        """REST 가져오기 경로 범위: traffic.import_dirs·프로젝트 디렉터리·증적 디렉터리 아래만 허용 (CLI 직접 모드는 검사하지 않음).
        NUL 문자가 든 경로(OS 가 표현할 수 없음, resolve 가 ValueError)와 해석 불가 경로는 범위 밖(False)으로 답해 라우트가 400 을 낸다 (RT-12)."""
        try:
            text = os.fspath(path)
        except TypeError:
            return False
        if "\x00" in str(text):
            return False
        try:
            resolved = Path(text).expanduser().resolve()
        except (OSError, RuntimeError, ValueError):
            return False
        roots = [p for p in list(self.config.import_dirs or []) + [self.project_dir, self.evidence_dir] if p]
        for root in roots:
            try:
                base = Path(root).expanduser().resolve()
            except (OSError, RuntimeError, ValueError):
                continue
            if resolved == base or base in resolved.parents:
                return True
        return False

    # ------------------------------------------------------------------ 조회 (플러그인·REST)
    def snapshot_for(self, session: Any = None, min_score: float = 0.6, include_os_noise: bool = False,
                     hosts: Iterable[str] | None = None) -> list[Flow]:
        return self.store.snapshot_for(session, min_score, include_os_noise, hosts)

    def select_session(self, policy: str = "current", *, ca_trust: str | None = None, tls_floor_lowered: bool | None = None,
                       exclude_tweaks: Iterable[str] = ()) -> CaptureSession | None:
        """FlowStore.select_session. 다른 플랫폼·앱·기기에서 끝난 세션은 고르지 않는다."""
        return self.store.select_session(policy, ca_trust=ca_trust, tls_floor_lowered=tls_floor_lowered, exclude_tweaks=exclude_tweaks,
                                         usable=self._of_target)

    def _of_target(self, sess: CaptureSession) -> bool:
        """점검 대상의 세션인지. 플랫폼·앱·기기 가운데 양쪽에 값이 있고 서로 다른 것이 있으면 다른 대상이다 (빈 값은 비교하지 않는다)."""
        own = self._target_fields()
        return not any(own[k] and getattr(sess, k) and str(own[k]) != str(getattr(sess, k)) for k in own)

    def _other_build(self, sess: CaptureSession) -> bool:
        """다른 빌드에서 수집한 세션임이 확실한지 (엔진이 결과 행에 남긴 세션별 빌드 기록)."""
        known = getattr(self.bridge, "other_build_session", None)
        return bool(known(sess.id)) if callable(known) else False

    def target_sessions(self) -> list[CaptureSession]:
        """점검 대상의 세션 목록 (다른 플랫폼·앱·기기의 세션 제외)."""
        return [s for s in self.store.sessions() if self._of_target(s)]

    def earlier_sessions(self) -> set[str]:
        return self.store.earlier_sessions()

    def carried_sessions(self, session_id: str) -> list[CaptureSession]:
        """자동 세션과 함께 판정할 이전 세션 (최근 순). 점검자가 시작한 세션이면 빈 목록.

        자동 세션은 서버를 켤 때마다 새로 열리므로 새 점검 회차가 아니다. 같은 대상·빌드의 이전 자동 세션을 거슬러 올라가 직전 점검자 세션까지
        함께 본다. 세션을 다시 열거나 CA 신뢰 상태를 물려주지 않는다: 재시작하는 사이에 기기의 CA 가 바뀌었을 수 있다. 순서는 시각이 아니라 저장소의
        목록(마지막으로 연 순서)으로 정한다: PC 시계가 되돌아가면 이전 세션의 시각이 더 늦을 수 있다."""
        sessions = self.store.sessions()
        at = next((i for i, s in enumerate(sessions) if s.id == session_id and s.auto), 0)
        before = [s for s in reversed(sessions[:at]) if self._of_target(s) and not self._other_build(s)]
        last = next((i for i, s in enumerate(before) if not s.auto), len(before))
        return before[: last + 1]

    def active_session(self) -> CaptureSession | None:
        return self.store.active_session()

    def sessions(self) -> list[CaptureSession]:
        return self.store.sessions()

    def hosts(self, session: Any = None) -> list[dict[str, Any]]:
        return self.store.hosts(session)

    def import_records(self) -> list[dict[str, Any]]:
        """가져오기 기록 목록 (FlowStore.import_records): 리포트 보강(report.enrich_snapshot) 이 쓴다."""
        return self.store.import_records()

    def _warning(self) -> str | None:
        """활성 캡처 세션이 없으면 배너 문구 (미세션 플로우 수신 여부와 무관: 프록시를 먼저 켠 점검자가 세션 없이 수집 중임을 대시보드·TUI 에서
        바로 알게, U2). 주기 경고 로그는 _tick 이 미세션 플로우를 실제로 받은 뒤에만 낸다."""
        if self.store.active_session() is None:
            return UNSESSIONED_WARNING
        return None

    def stats(self, session: Any = None) -> dict[str, Any]:
        out = self.store.stats(session)
        out["watch_dir"] = self.config.watch_dir
        out["warning"] = self._warning()
        return out

    def status(self) -> dict[str, Any]:
        """엔진 snapshot()['traffic'] · engine_info()['traffic']: stats() + enabled/description/1차 도메인/수신 여부."""
        out = self.stats()
        patterns, source = self.first_party_hosts()
        active = out.get("active_session") or {}
        out.update({"enabled": True, "description": self.description, "first_party_hosts": patterns, "first_party_source": source,
                    "received_any": self._received_any, "operator_session_started": self._operator_session,
                    "ca_trust": active.get("ca_trust") if active else None,
                    "ca_trust_ko": CA_TRUST_KO.get(str(active.get("ca_trust"))) if active else None,
                    "queue": self._queue.qsize() if self._queue is not None else 0,
                    "tracker_list": bool(self._tracker), "mask_mode": self.config.mask_mode,
                    "attribution_sources": self.attribution_sources()})
        return out

    def attribution_sources(self) -> dict[str, Any]:
        """귀속 상향 근거 상태 (status()['attribution_sources']).

        uid_lookup.state: off(설정 끔) | unsupported(iOS) | idle(조회 전) | active(조회 경로 확인: shell·adb-root·su) | failed(재시도 대기);
        wireguard.state: active(transport: wireguard + 포함 앱 선언, Android) | unsupported(iOS 대상의 선언) | off; hook_join.source:
        memory(후킹 서비스 버퍼) | evidence(증적 jsonl) | none. applied 는 그 근거가 수준을 올렸거나 근거를 남긴 플로우 수 (이 서버 수명 안)."""
        if not self._uid_lookup_enabled():
            uid_state = "off" if self.platform == "android" else "unsupported"
        elif self._uid_error is not None:
            uid_state = "failed"
        elif self._uid_access:
            uid_state = "active"
        else:
            uid_state = "idle"
        wg = self.attributor.wireguard
        return {"uid_lookup": {"state": uid_state, "access": self._uid_access, "pending": len(self._uid_pending),
                               "applied": self._attr_counts["uid"], "error": self._uid_error},
                "wireguard": {"state": "active" if wg else ("unsupported" if self._wireguard_declared() else "off"),
                              "peer": wg["peer"] if wg else None, "apps": wg["apps"] if wg else [],
                              "applied": self._attr_counts["wireguard"]},
                "hook_join": {"source": self._hook_source, "records": self._hook_feed.records, "applied": self._attr_counts["hook"],
                              "window_s": HOOK_JOIN_WINDOW_S}}

    def query(self, **filters: Any) -> tuple[int, list[dict[str, Any]]]:
        """REST/CLI 목록 → (총 건수, flow_summary 행). limit ≤ 500."""
        allowed = {"session", "host", "kind", "scheme", "status", "tag", "attr_min", "since", "until", "q", "limit", "offset", "order"}
        kwargs = {k: v for k, v in filters.items() if k in allowed and v is not None}
        kwargs["limit"] = max(0, min(int(kwargs.get("limit", 200) or 200), 500))
        total, flows = self.store.query(**kwargs)
        return total, [flow_summary(f) for f in flows]

    def get(self, flow_id: str, body: str = "preview") -> Flow | None:
        """플로우 사본. body='full' 이면 request/response.body.text 에 저장된 전체 본문(파일, ≤ body_limit)을 넣는다."""
        flow = self.store.get(flow_id)
        if flow is None or body != "full":
            return flow
        for side in ("request", "response"):
            message = getattr(flow, side)
            if not message:
                continue
            message = dict(message)
            body_dict = dict(message.get("body") or {})
            text = self.store.body(flow.id, side)
            if text is not None:
                body_dict["text"] = text
            message["body"] = body_dict
            setattr(flow, side, message)
        return flow

    def reset_item(self, item_id: str) -> None:
        self._pending_triggers.pop(str(item_id), None)

    # ------------------------------------------------------------------ 생명주기
    async def run(self, bridge: Any) -> None:
        """엔진이 띄우는 본 작업: 저장소 복원 → 세션 준비 → 수집 워커·주기 루프·감시 루프 → stop() 까지 대기.

        종료 요청은 되돌리지 않는다: run() 보다 먼저 불린 stop()(엔진의 시작 직후 종료, 직접 호출)은 저장소 준비·세션 시작·루프 없이 곧바로
        반환하게 하고(이전: 종료 상태를 초기화해 요청을 잃고, stop() 이 이미 끝나 다음 stop() 도 무시되어 run() 이 끝나지 않음), 준비 중에
        불린 stop() 은 각 준비 단계 뒤에 확인해 루프·자동 세션을 만들지 않고 반환한다 (종료 뒤 남는 작업 방지)."""
        self.bridge = bridge
        self.loop = asyncio.get_running_loop()
        if self._stopping:
            self._stop_event = self._stop_event or asyncio.Event()
            self._stop_event.set()
            return
        self._stop_event = asyncio.Event()
        self._queue = asyncio.Queue(maxsize=INGEST_QUEUE_MAX)
        self._started = True
        try:
            if self._tracker_error:
                self._log(self._tracker_error, "warn")
            await asyncio.to_thread(self._prepare_store)
            if self._stopping:
                return
            await asyncio.to_thread(self._reapply_recorded_attribution)
            if self._stopping:
                return
            self._refresh_static(force=True)
            self._poll_bypass()
            self._poll_skew()
            self._log_attribution_setup()
            await self._on_started()
            if self._stopping:
                return
            self._spawn(self._ingest_worker(), loop_task=True)
            self._spawn(self._tick_loop(), loop_task=True)
            if self.config.watch_dir:
                self._spawn(self._watch_loop(), loop_task=True)
            self._publish_flows(force=True)
            await self._stop_event.wait()
        finally:
            self._started = False

    def _prepare_store(self) -> None:
        self.store.reload()
        self.store.prune_bodies()

    def _reapply_recorded_attribution(self) -> int:
        """(워커 스레드, 시작 시) 기록된 근거로 상향 수준을 다시 계산해 저장한다 → 바뀐 플로우 수. 소켓 조회를 기다리며 보류한 WireGuard·후킹
        상향이 서버 중단(강제 종료 포함)으로 적용되지 않은 채 남은 플로우를 복구한다 (근거·methods 는 있고 수준만 낮은 상태). 새 근거는 모으지
        않는다 (현재 설정을 과거 플로우에 적용하지 않음)."""
        changed = 0
        for flow in self.store.evidence_flows():
            updated = self.attributor.reapply(flow)
            if updated is not None and self.store.upgrade_attribution(flow.id, updated) is not None:
                changed += 1
        return changed

    async def _on_started(self) -> None:
        """run() 직후 세션 준비 (DemoTraffic 이 재정의). auto_session 이면 활성 세션이 없을 때 '자동 시작' 세션을 연다."""
        if self.config.auto_session and self.store.active_session() is None:
            sess = self.store.start_session(**self._session_context(name=AUTO_SESSION_NAME, auto=True, ca_trust="unknown"))
            self._log(f"캡처 세션 자동 시작: {sess.id} (traffic.auto_session, CA 신뢰 미확인 → flows session update --ca-trust 로 지정)")

    async def stop(self) -> None:
        """멱등 종료: 대기열 처리(최대 5초) → 루프 취소 → 저장소 flush·세션 기록 → run() 반환."""
        if self._stopped:
            return
        self._stopping = True
        if self._queue is not None and self._started:
            try:
                await asyncio.wait_for(self._queue.join(), STOP_DRAIN_S)
            except asyncio.TimeoutError:
                self._log(f"수집 대기열 {self._queue.qsize()}건 미처리 상태로 종료", "warn")
        if self._watch_stop is not None:
            self._watch_stop.set()
        for task in list(self._loops):
            if not task.done():
                task.cancel()
        self._release_uid_pending()                      # 조회 대기로 보류한 상향을 종료 전에 적용·기록 (재시작 뒤 근거와 수준 불일치 방지)
        self._publish_flows(force=True)
        try:
            await asyncio.to_thread(self.store.close)
        except Exception as e:  # noqa: BLE001
            self._log(f"종료 전 트래픽 기록 저장 실패 ({savefile.reason(e)}) → 마지막 저장 이후의 기록 유실, 파일 잠금·권한·디스크 공간 확인", "error")
        self._stopped = True
        if self._stop_event is not None:
            self._stop_event.set()
        pending = [t for t in self._tasks if not t.done()]
        if pending:
            try:
                await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), 1.0)
            except asyncio.TimeoutError:
                for task in pending:
                    task.cancel()

    async def on_device(self, connected: bool) -> None:
        changed = bool(connected) != self.device_connected
        self.device_connected = bool(connected)
        if changed and not connected and self.config.foreground_sampler:
            self._log("기기 연결 해제 → 전면 앱 샘플링 일시 중지")
        if changed and connected:
            # 재연결(다른 기기·재부팅 가능): 소켓 소유자 조회 경로를 다시 확인하고 실패 대기를 풀어 즉시 재개한다. uid 표·소켓 관측은 기기
            # 단위라 다음 조회에서 boot_id 가 이전과 같을 때만 유지하고(같은 기기·같은 부팅), 다르거나 확인할 수 없으면 비운다. 패키지 표는
            # 기기와 무관하게 다음 조회에서 전체를 다시 읽는다.
            self._uid_access = None
            self._uid_error = None
            self._uid_retry_at = -1e9
            self._uid_packages_at = -1e9
            self._uid_verify = True
            self._uid_reconnect_at = self.clock.monotonic()

    def _release_uid_pending(self, before: float | None = None) -> int:
        """조회 대기 플로우를 대기에서 빼고 보류한 상향을 적용한다 → 해제한 수. before 가 있으면 그 시각(단조) 전에 등록한 플로우만
        (기기 변경 때 이전 기기 연결의 플로우), 없으면 모두 (stop())."""
        fids = [fid for fid, entry in self._uid_pending.items() if before is None or entry[0] < before]
        for fid in fids:
            self._drop_uid_pending(fid)
        return len(fids)

    def _reset_device_attribution(self, why: str, before: float) -> None:
        """기기 단위 귀속 상태 초기화: 이전 기기 연결에서 등록한 대기 플로우를 먼저 해제(그 기기의 소켓 관측으로 마지막 판단 후 보류 상향
        적용, 새 기기 표로 맞추지 않음)한 뒤 소켓 관측·uid 표를 비운다. 그 뒤에 등록한 대기 플로우는 새 기기 표로 계속 조회한다."""
        released = self._release_uid_pending(before)
        self.attributor.reset_device()
        self._log(UID_DEVICE_RESET_LOG.format(why=why, n=released), "warn")

    def _log_attribution_setup(self) -> None:
        """시작 시 WireGuard 앱별 터널 선언 결과 1줄 (선언이 없으면 생략). 대상 앱이 포함 앱에 없거나 iOS 대상이면 warn."""
        wg = self.attributor.wireguard
        if wg is None:
            if self._wireguard_declared() and self.platform != "android":
                self._log(WG_IOS_LOG, "warn")
            return
        app = self.attributor.app
        if app and set(wg["apps"]) == {app}:
            result, level = WG_APP_RESULT, "info"
        elif app and app in wg["apps"]:
            result, level = WG_SHARED_RESULT, "warn"
        else:
            result, level = WG_MISSING_RESULT.format(app=app or "target.package 미지정"), "warn"
        self._log(WG_SETUP_LOG.format(peer=wg["peer"], apps=", ".join(wg["apps"]), result=result), level)

    # ------------------------------------------------------------------ 세션
    def _target_fields(self) -> dict[str, Any]:
        """세션에 기록하는 점검 대상: 기기·플랫폼·앱."""
        return {"device": getattr(self.target, "device", None), "platform": self.platform, "app": str(getattr(self.target, "package", "") or "")}

    def _session_context(self, **fields: Any) -> dict[str, Any]:
        """새 세션의 기본 필드: 기기·플랫폼·앱·프록시·후킹 세션·시각 차이·우회 스크립트."""
        out: dict[str, Any] = {
            **self._target_fields(),
            "proxy": {"tool": self.config.proxy_tool, "listen": self.config.proxy_listen, "transport": self.config.transport},
            "bypass_active": [str(n) for n in (self._bridge_call("active_bypass", []) or [])],
            "hook_session_id": self._bridge_call("hook_session_id"),
        }
        skew = self._bridge_call("hook_skew_ms")
        if isinstance(skew, (int, float)) and not isinstance(skew, bool):
            out["skew_ms"] = int(skew)
        out.update({k: v for k, v in fields.items() if v is not None})
        return out

    async def session_action(self, action: str, **fields: Any) -> dict[str, Any]:
        """REST/CLI 세션 명령 (start|stop|update|mark|resume) → CaptureSession 사전. 오류는 SessionConflict(409)/SessionNotFound(404)/
        SessionRequestError(400)."""
        action = str(action or "").strip().lower()
        fields = {k: v for k, v in fields.items() if v is not None}
        if str(fields.get("ca_trust", "")).lower() == "auto":
            raise SessionRequestError(CA_AUTO_REJECT)
        if "ca_trust" in fields:
            trust = str(fields["ca_trust"]).strip().lower()
            if trust not in CA_TRUST_VALUES:
                raise SessionRequestError(f"ca_trust 는 {'|'.join(CA_TRUST_VALUES)} 중 하나 (현재 값: {fields['ca_trust']!r})")
            fields["ca_trust"] = trust
        if action == "start":
            allowed = ("id", "name", "ca_trust", "tls_floor_lowered", "transport", "tweaks", "notes", "ca_hash", "ca_fingerprint",
                       "proxy_reachable")
            start_fields = {k: fields[k] for k in allowed if k in fields}
            start_fields.setdefault("ca_trust", "unknown")
            sess = self.store.start_session(**self._session_context(**start_fields))
            self._operator_session = True
            self._log(f"캡처 세션 시작: {sess.id} ({sess.name or '이름 없음'}, CA 신뢰 {CA_TRUST_KO.get(sess.ca_trust, sess.ca_trust)}"
                      + (f", 기기 전역 신뢰 변경 {', '.join(sess.tweaks)}" if sess.tweaks else "") + ")")
            self._publish_flows(force=True)
            return sess.to_dict()
        if action == "stop":
            await self._drain_queue()                 # 이미 수락한 플로우를 세션 종료·flow-end 평가 전에 적재
            sess = self.store.stop_session(fields.get("id"), reason="operator")
            self._log(f"캡처 세션 종료: {sess.id} (플로우 {sess.flows}건, TLS 실패 {sess.tls_failures}건) → 세션 기준 판정 확정")
            self._trigger_flow_end()
            self._publish_flows(force=True)
            return sess.to_dict()
        if action == "update":
            allowed = ("name", "ca_trust", "tls_floor_lowered", "transport", "tweaks", "notes", "ca_hash", "ca_fingerprint",
                       "proxy_reachable", "skew_ms")
            update_fields = {k: fields[k] for k in allowed if k in fields}
            retag = str(fields.get("retag", "")).strip().lower() in ("1", "true", "yes", "on")
            checked = "ca_hash" in update_fields or "ca_fingerprint" in update_fields
            if checked:
                await self._drain_queue()             # 확인 전에 수락한 플로우를 먼저 적재 (확인 뒤에 온 것으로 세지 않게)
            before = self.store.get_session(fields["id"]) if fields.get("id") else self.store.active_session()
            sess = self.store.update_session(fields.get("id"), **update_fields)
            self._log(f"캡처 세션 갱신: {sess.id} ({', '.join(sorted(update_fields)) or '변경 없음'})")
            if "ca_trust" in update_fields:
                self._relabel_trust(sess, retag=retag)
            if checked and before is not None and self._ca_record(sess) not in (None, self._ca_record(before)):
                self.store.flag_before_ca_check(sess.id)
            if {"ca_trust", "tweaks"} & set(update_fields):
                self._queue_pairs(PINNING_TRIGGERS)
            if "tls_floor_lowered" in update_fields:
                self._queue_pairs((("NETWORK-03", "flow.tls"),))
            self._publish_flows(force=True)
            return sess.to_dict()
        if action == "mark":
            marker = fields.get("marker") if isinstance(fields.get("marker"), dict) else {}
            kind = marker.get("kind") or fields.get("kind") or "phase"
            label = marker.get("label") or fields.get("label")
            ts = marker.get("ts") or fields.get("ts")
            sess = self.store.mark(kind, label, ts, session_id=fields.get("id"))
            self._log(f"캡처 세션 마커: {sess.id} {kind}" + (f" ({label})" if label else ""))
            if str(kind).lower() == "consent":
                consent_ts = parse_iso(sess.markers[-1].get("ts"))
                if consent_ts is not None:
                    self.store.retag_consent(sess.id, consent_ts)
                self._queue_pairs(HOSTS_TRIGGERS)
            return sess.to_dict()
        if action == "resume":
            sid = fields.get("id")
            if not sid:
                raise SessionRequestError(self.resume_hint())
            sess = self.store.resume_session(str(sid))
            self._operator_session = True
            self._log(f"캡처 세션 재개: {sess.id}")
            self._publish_flows(force=True)
            return sess.to_dict()
        raise SessionRequestError(f"알 수 없는 action: {action}")

    def resume_hint(self) -> str:
        """resume 에 id 가 없을 때의 안내: 최근 종료 세션 id (최대 3개, 종료 시각 역순)를 실제 값으로 적는다 (E2E-08). 서버·CLI 의 사전
        검사도 같은 문구를 쓰도록 공개 메서드로 둔다."""
        ended = [s for s in self.store.sessions() if s.ended]
        if not ended:
            return RESUME_NO_SESSION_HINT
        ended.sort(key=lambda s: (parse_iso(s.ended) or 0.0, s.id), reverse=True)
        ids = [s.id for s in ended[:3]]
        return RESUME_ID_HINT.format(id=ids[0], ids=", ".join(ids))

    @staticmethod
    def _ca_record(sess: CaptureSession) -> tuple[str, str | None, str | None] | None:
        """세션의 CA 확인 기록 (신뢰 상태, 해시, 지문). 기록이 없으면 None."""
        return (sess.ca_trust, sess.ca_hash, sess.ca_fingerprint) if sess.ca_hash or sess.ca_fingerprint else None

    def _relabel_trust(self, sess: CaptureSession, *, retag: bool) -> None:
        """세션 ca_trust 갱신 뒤 플로우 기록 정리 (D2). 미확인(unknown) 상태로 수락된 플로우는 갱신 값으로 기록한다 (자동 세션의 사후 지정
        경로: 세션 안에서 신뢰 상태는 하나라는 계약). 다른 신뢰 상태에서 수락된 플로우는 retag 지정 시에만 재지정하고, 아니면 flow.pinning
        이 세션 값과 다른 플로우를 제외한다는 사실을 경고 로그로 알린다."""
        counts = self.store.flow_trust_counts(sess.id)
        new = str(sess.ca_trust or "unknown")
        if counts.get("unknown") and new != "unknown":
            changed = self.store.retag_ca_trust(sess.id, new, only_unknown=True)
            self._log(f"캡처 세션 {sess.id} 플로우 {len(changed)}건 CA 신뢰 미확인 → {CA_TRUST_KO.get(new, new)} 기록 (세션 갱신 값 적용)")
        other = {t: n for t, n in counts.items() if t not in ("unknown", new)}
        if not other:
            return
        desc = ", ".join(f"{CA_TRUST_KO.get(t, t)} {n}건" for t, n in sorted(other.items()))
        if retag:
            changed = self.store.retag_ca_trust(sess.id, new)
            self._log(f"캡처 세션 {sess.id} 플로우 {len(changed)}건 ca_trust 재지정 ({desc} → {CA_TRUST_KO.get(new, new)}, retag)")
        else:
            self._log(TRUST_MISMATCH_LOG.format(id=sess.id, n=sum(other.values()), desc=desc, new=new), "warn")

    async def _drain_queue(self, timeout: float = STOP_DRAIN_S) -> bool:
        """수집 대기열이 빌 때까지 기다린다 (최대 timeout 초). 비었으면 True."""
        if self._queue is None or not self._started:
            return True
        try:
            await asyncio.wait_for(self._queue.join(), timeout)
            return True
        except asyncio.TimeoutError:
            return False

    def end_active_session(self, reason: str) -> CaptureSession | None:
        """활성 세션 종료 (엔진 stop 의 server-stop 등). 세션이 없으면 None. 종료 후 flow.* 스펙 전체를 by='flow-end' 로 요청.

        동기 호출(엔진 종료 순서상 대기열 처리 전)이어도 이미 수락한 플로우는 수락 시점 문맥(세션·ca_trust)으로 적재되므로 세션이
        바뀌지 않는다 (ingest 가 문맥을 배치와 함께 대기열에 넣는다)."""
        if self.store.active_session() is None:
            return None
        sess = self.store.stop_session(reason=reason if reason in ("operator", "server-stop", "replaced") else "operator")
        self._log(f"캡처 세션 종료: {sess.id} ({reason})")
        self._trigger_flow_end()
        return sess

    # ------------------------------------------------------------------ 트리거
    def _flow_specs(self) -> dict[str, set[str]]:
        now = self.clock.monotonic()
        if self._spec_cache is not None and now - self._spec_cache[0] < 2.0:
            return self._spec_cache[1]
        raw = self._bridge_call("flow_specs", {}) or {}
        specs: dict[str, set[str]] = {}
        for item_id, spec_list in raw.items():
            names = {str(_get(s, "name") or "") for s in (spec_list or [])}
            names.discard("")
            if names:
                specs[str(item_id)] = names
        self._spec_cache = (now, specs)
        return specs

    def _queue_pairs(self, pairs: Iterable[tuple[str, str]]) -> None:
        declared = self._flow_specs()
        now = self.clock.monotonic()
        for item_id, spec in pairs:
            if spec not in declared.get(item_id, set()):
                continue
            entry = self._pending_triggers.get(item_id)
            if entry is None:
                entry = {"names": set(), "due": now + TRIGGER_DEBOUNCE_S}
                self._pending_triggers[item_id] = entry
            entry["names"].add(spec)

    def _fire_due_triggers(self, force: bool = False) -> None:
        now = self.clock.monotonic()
        fn = getattr(self.bridge, "trigger_checks", None) if self.bridge is not None else None
        for item_id in list(self._pending_triggers):
            entry = self._pending_triggers[item_id]
            if not force and entry["due"] > now:
                continue
            del self._pending_triggers[item_id]
            if callable(fn):
                try:
                    fn(item_id, set(entry["names"]), "flow")
                except Exception as e:  # noqa: BLE001
                    self._log(f"항목 재점검 요청 실패 ({item_id}): {type(e).__name__}: {e}", "warn")

    def _trigger_flow_end(self) -> None:
        fn = getattr(self.bridge, "trigger_checks", None) if self.bridge is not None else None
        self._spec_cache = None
        for item_id, names in self._flow_specs().items():
            self._pending_triggers.pop(item_id, None)
            if callable(fn):
                try:
                    fn(item_id, set(names), "flow-end")
                except Exception as e:  # noqa: BLE001
                    self._log(f"항목 재점검 요청 실패 ({item_id}): {type(e).__name__}: {e}", "warn")

    def _trigger_pairs_for(self, flow: Flow, new_host: bool) -> set[tuple[str, str]]:
        tags = set(flow.tags)
        pairs: set[tuple[str, str]] = set()
        for tagset, targets in TRIGGER_TABLE:
            if tags & tagset:
                pairs.update(targets)
        if ("handshake_failed" in tags or "decrypted" in tags) and flow.host_class in FIRST_PARTY_CLASSES:
            pairs.update(PINNING_TRIGGERS)
        if new_host or flow.host_class == "tracker":
            pairs.update(HOSTS_TRIGGERS)
        return pairs

    # ------------------------------------------------------------------ 수집 (실시간)
    def _effective_session(self, explicit: str | None) -> str | None:
        if explicit and self.store.get_session(str(explicit)) is not None:
            return str(explicit)
        active = self.store.active_session()
        return active.id if active is not None else None

    async def ingest(self, events: Any, *, session: str | None = None, source_ip: str | None = None) -> IngestReport:
        """POST /api/flows: 이벤트 봉투만 검사하고 배치를 대기열에 넣는다 (마스킹은 워커 스레드). 대기열 포화 → IngestQueueFull(429)."""
        if isinstance(events, dict) and isinstance(events.get("events"), list):
            items = list(events["events"])           # 배치 본문 {"schema", "events": [...]} 그대로 넘긴 경우
        else:
            items = [events] if isinstance(events, dict) else list(events or [])
        rejected: list[dict[str, Any]] = []
        accepted: list[dict[str, Any]] = []
        for index, evt in enumerate(items):
            reason = envelope_error(evt)
            if reason:
                rejected.append({"index": index, "reason": reason})
            else:
                accepted.append(evt)
        sid = self._effective_session(session)
        if accepted:
            # 세션·CA 신뢰·우회 구간은 수락 시점 값으로 고정한다: 대기열 처리 전에 세션이 바뀌거나(stop/start, 엔진 종료의 server-stop)
            # ca_trust 가 갱신돼도 이미 수락한 플로우는 수락 당시 세션의 증적으로 남는다.
            batch = (accepted, session, source_ip, self._ingest_context(live=True))
            if self._queue is None or not self._started:
                await self._process_batch(batch)
            else:
                try:
                    self._queue.put_nowait(batch)
                except asyncio.QueueFull:
                    raise IngestQueueFull(QUEUE_FULL) from None
        return IngestReport(accepted=len(accepted), rejected=rejected, session=sid)

    async def _ingest_worker(self) -> None:
        assert self._queue is not None
        while True:
            batch = await self._queue.get()
            try:
                await self._process_batch(batch)
            except Exception as e:  # noqa: BLE001
                self._log(f"플로우 수집 처리 오류: {type(e).__name__}: {e}", "warn")
            finally:
                self._queue.task_done()

    async def _process_batch(self, batch: tuple[Any, ...]) -> None:
        """(이벤트, 지정 세션, 송신 IP[, 수락 시점 문맥]) → 워커 스레드 마스킹 후 루프에서 적재. 문맥이 없으면 지금 만든다."""
        events, session, _source_ip = batch[0], batch[1], batch[2]
        ctx = batch[3] if len(batch) > 3 and isinstance(batch[3], dict) else self._ingest_context(live=True)
        flows, invalid, skipped = await asyncio.to_thread(self._process_events, events, session, ctx)
        if invalid:
            self.store.note_invalid(invalid)
        for start in range(0, len(flows), APPEND_SLICE):          # 큰 배치도 루프를 오래 붙잡지 않게 나눠 적재
            self._append_flows(flows[start:start + APPEND_SLICE])
            if start + APPEND_SLICE < len(flows):
                await asyncio.sleep(0)

    def _process_events(self, events: list[dict[str, Any]], session: str | None, ctx: dict[str, Any]) -> tuple[list[Flow], int, int]:
        """워커 스레드: normalize_event → 세션 배정 → derive_and_mask → 분류·귀속 → 본문 파일."""
        flows: list[Flow] = []
        invalid = skipped = 0
        for evt in events:
            try:
                fd = normalize_event(evt)
            except Exception:  # noqa: BLE001 - 형식이 어긋난 이벤트 1건이 배치 전체를 막지 않게
                fd = None
            if fd is None:
                invalid += 1
                continue
            self._client_extras(evt, fd)
            try:
                flow = self._finish_flow(fd, ctx, explicit_session=session)
            except Exception:  # noqa: BLE001
                invalid += 1
                continue
            if flow is None:
                skipped += 1
                continue
            flows.append(flow)
            if len(flows) % 25 == 0:
                time.sleep(0)                 # GIL 양보: 큰 배치에서도 이벤트 루프 응답 유지
        return flows, invalid, skipped

    @staticmethod
    def _client_extras(evt: Any, fd: dict[str, Any]) -> None:
        """애드온 client 객체의 귀속용 필드를 정규화 사전에 옮긴다 (파서가 읽지 않는 키): port(클라이언트 소스 포트, peername 이 없을 때만),
        mode(프록시 모드 종류: client.mode, 없으면 proxy_mode 의 앞부분 — 'wireguard:keys.json@51821' → wireguard). 필드가 없는 이벤트(이전
        애드온·다른 수집기)는 그대로 둔다."""
        raw = evt.get("client") if isinstance(evt, dict) and isinstance(evt.get("client"), dict) else None
        client = fd.get("client")
        if raw is None or not isinstance(client, dict):
            return
        port = raw.get("port")
        if client.get("port") is None and isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536:
            client["port"] = port
        mode = raw.get("mode")
        if not isinstance(mode, str) or not mode.strip():
            spec = raw.get("proxy_mode")
            mode = re.split(r"[:@]", spec, maxsplit=1)[0] if isinstance(spec, str) else ""
        mode = mode.strip().lower()
        if mode in _PROXY_MODES:
            client["mode"] = mode

    def _ingest_context(self, *, live: bool) -> dict[str, Any]:
        """스레드 처리용 불변 문맥 (루프에서 만든다): 설정·세션 창·우회 구간·분류 목록."""
        sessions: dict[str, dict[str, Any]] = {}
        for sess in self.store.sessions():
            consent = next((parse_iso(m.get("ts")) for m in sess.markers if str(m.get("kind")) == "consent"), None)
            sessions[sess.id] = {"ca_trust": sess.ca_trust, "tweaks": list(sess.tweaks), "consent_ts": consent,
                                 "start": parse_iso(sess.started), "end": parse_iso(sess.ended) if sess.ended else None}
        active = self.store.active_session()
        return {"live": live, "now": float(self.clock.now()), "sessions": sessions, "active": active.id if active is not None else None,
                "bypass_now": [str(n) for n in (self._bridge_call("active_bypass", []) or [])] if live else [],
                "bypass_intervals": list(self._bypass_intervals), "mode": self.config.mask_mode,
                "markers": list(self.config.pii_markers or []), "body_preview": int(self.config.body_preview),
                "body_limit": int(self.config.body_limit), "scan_binary": bool(self.config.scan_binary)}

    def _assign_session(self, ts: float, ctx: dict[str, Any], *, by_window: bool) -> tuple[str | None, str]:
        """(세션 id, 배정 방식 window|active|none).

        실시간(by_window=False)은 수락 시점의 활성 세션. 가져오기(by_window=True)는 시각이 들어가는 세션 창(시작 −1초부터 종료|지금 +1초까지)
        중 가장 최근 세션, 창 밖이면 활성 세션 시작(−1초) 이후 시각일 때만 활성 세션, 그보다 이른 플로우는 미세션으로 둔다 (과거 캡처가
        현재 단계 세션의 ca_trust 를 물려받아 다른 단계의 피닝 증적이 되지 않게)."""
        if by_window:
            best: tuple[float, str] | None = None
            for sid, info in ctx["sessions"].items():
                start = info.get("start")
                end = info.get("end") if info.get("end") is not None else ctx["now"]
                if start is None or not (start - 1.0 <= ts <= end + 1.0):
                    continue
                if best is None or start > best[0]:
                    best = (start, sid)
            if best is not None:
                return best[1], "window"
            active = ctx.get("active")
            start = (ctx["sessions"].get(active) or {}).get("start") if active else None
            if active and start is not None and ts >= start - 1.0:
                return active, "active"
            return None, "none"
        if ctx.get("active"):
            return ctx["active"], "active"
        return None, "none"

    def _bypass_at(self, ts: float, ctx: dict[str, Any]) -> list[str]:
        names = [name for start, end, name in ctx["bypass_intervals"] if start - 1.0 <= ts <= (end if end is not None else ts) + 1.0]
        for name in ctx.get("bypass_now") or []:
            if name not in names:
                names.append(name)
        return names

    def _finish_flow(self, fd: dict[str, Any], ctx: dict[str, Any], *, explicit_session: str | None = None) -> Flow | None:
        """정규화 사전 → Flow(저장값은 mask_mode 적용) + 세션·분류·CA 신뢰·우회·귀속·본문 파일 (ignore_hosts 는 None).

        세션 배정 방식(explicit|window|active|none)은 직렬화되지 않는 flow.assigned_by 에 남긴다 (가져오기 보고서 주석용)."""
        fd = dict(fd)
        ts = float(fd.get("ts") or ctx["now"])
        sid = explicit_session if explicit_session in ctx["sessions"] else None
        if sid is None and fd.get("session") in ctx["sessions"]:
            sid = fd.get("session")
        how = "explicit" if sid else None
        if sid is None:
            sid, how = self._assign_session(ts, ctx, by_window=not ctx["live"])
        fd["session"] = sid
        key = str(fd.get("dedupe_key") or "")
        if key.startswith("tls_ok|"):
            fd["dedupe_key"] = f"{key}|{sid or '-'}"
        flow = derive_and_mask(fd, mode=ctx["mode"], markers=ctx["markers"], body_preview=ctx["body_preview"],
                               body_limit=ctx["body_limit"], scan_binary=ctx["scan_binary"], now=ctx["now"])
        host = normalize_host(flow.host)
        if host and self.config.ignore_hosts and match_host(host, self.config.ignore_hosts):
            return None
        cls, fp_source = self.classify(host) if host else ("unknown", "none")
        flow.host_class = cls
        flow.first_party_source = fp_source
        info = ctx["sessions"].get(sid or "") or {}
        flow.ca_trust = str(info.get("ca_trust") or "unknown")
        flow.bypass_active = self._bypass_at(flow.ts, ctx)
        if cls in ("third_party_sdk", "tracker") and "third_party" not in flow.tags:
            flow.tags.append("third_party")
        consent_ts = info.get("consent_ts")
        if consent_ts is not None and flow.ts < consent_ts and cls in ("third_party_sdk", "tracker") and "consent_before" not in flow.tags:
            flow.tags.append("consent_before")
        if cls == "ip_literal" and "ip_literal" not in flow.tags:
            flow.tags.append("ip_literal")
        flow.attribution = self.attributor.attribute(flow, in_session=sid is not None, host_class=cls, hold=self._awaits_socket(flow))
        flow.assigned_by = how
        for side in ("request", "response"):
            text = flow.full_bodies.get(side)
            message = getattr(flow, side)
            if text is None or not message:
                continue
            body = message.get("body") or {}
            ref = self.store.write_body(text)          # 파일 이름은 기록하는 본문의 서버 계산 해시 (이벤트 sha256 불신)
            if ref:
                body["file"] = ref
        flow.full_bodies = {}
        return flow

    def _append_flows(self, flows: list[Flow], report: ImportReport | None = None, fresh: set[str] | None = None) -> tuple[int, int]:
        """루프에서 저장소 적재 → (신규, 병합). 트리거·WS 행·세션 호스트·경고 상태를 갱신한다.

        fresh 는 이미 가져온 파일을 다시 읽을 때만 준다: 이번 읽기에서 새로 저장한 id 모음이며, 그 밖의 기록은 건수를 다시 세지 않는다."""
        new_count = merged_count = assigned_count = kept_count = 0
        threshold = float(self.config.min_attribution)
        pairs: set[tuple[str, str]] = set()
        now = self.clock.monotonic()
        for flow in flows:
            late = self.attributor.upgrade(flow, hold=self._awaits_socket(flow))   # 워커 스레드 계산 뒤 도착한 근거(소켓 표·후킹 기록)
            if late is not None:
                flow.attribution = late
            stored, how = self.store.add(flow, recount=fresh is None or flow.id in fresh)
            is_new, assigned = how == "new", how == "assigned"
            self._received_any = True
            if flow.session is None:
                self._unsessioned_seen = True
            if is_new:
                new_count += 1
                self._pending_rows.append(flow_summary(flow))
                self._note_sources(flow.attribution)
                if fresh is not None:
                    fresh.add(flow.id)
            elif assigned:
                assigned_count += 1
                flow = stored                                 # 재평가는 합친 뒤의 세션·귀속·태그 기준
            else:
                merged_count += 1
                kept_count += bool(flow.session) and stored.session != flow.session
            if is_new and self._uid_candidate(flow):          # 병합 갱신(websocket_message 등)은 기존 플로우의 대기·근거를 따른다
                self._uid_pending[flow.id] = [now, 0.0]
                while len(self._uid_pending) > UID_PENDING_MAX:
                    self._drop_uid_pending(next(iter(self._uid_pending)))     # 가장 오래된 대기: 보류한 상향을 적용하고 뺀다
            host = normalize_host(flow.host)
            seen = self._session_hosts.setdefault(flow.session or "", set())
            new_host = bool(host) and host not in seen
            if host:
                seen.add(host)
            if float(flow.attribution.get("score") or 0.0) >= threshold:
                pairs |= self._trigger_pairs_for(flow, new_host and (is_new or assigned))
        if len(self._pending_rows) > WS_BATCH_LIMIT * 4:
            del self._pending_rows[:-WS_BATCH_LIMIT * 4]
        if report is not None:
            report.imported += new_count
            report.assigned += assigned_count
            report.merged += merged_count
            report.kept += kept_count
        if pairs:
            self._queue_pairs(sorted(pairs))
        return new_count, merged_count + assigned_count

    # ------------------------------------------------------------------ 가져오기
    async def import_file(self, path: str | os.PathLike[str], *, kind: str | None = None, session: str | None = None,
                          responses: str | os.PathLike[str] | None = None, force: bool = False) -> ImportReport:
        """내보내기 파일 가져오기 → ImportReport. 파일 없음 404, 형식·크기·엔티티·mitmproxy 미설치 400 (ImportFileError),
        알 수 없는 세션 404 (SessionNotFound). imports.json 에 같은 sha256 으로 가져오기를 마친 기록이 있으면(경로 무관) force 가 아닌 한
        건너뛰고 notes 로 알린다 (같은 내보내기를 두 번 가져와 count 가 배가되는 것을 막는다, D9). session 을 지정했으면 건너뛰지 않고 다시 읽어
        세션 없는 기록만 그 세션에 넣는다 (report.assigned, 건수는 다시 세지 않음).
        명시 kind 는 sha256 건너뜀보다 먼저 파일 판별 결과와 비교한다: 다른 형식으로 판별되면 400 `형식 불일치` (이미 가져온 파일에 잘못된
        --kind 를 주어도 조용한 0건 성공이 되지 않게, E2E-09). 판별 불가 파일은 명시 kind 를 그대로 쓴다."""
        p = Path(path).expanduser()
        if not p.is_file():
            err = ImportFileError(IMPORT_MISSING.format(path=path))
            err.status_code = 404
            raise err
        if kind:
            if kind not in IMPORT_KINDS:
                raise ImportFileError(IMPORT_UNKNOWN.format(path=path))
            detected = await asyncio.to_thread(_detect_kind_or_none, p)
            if detected is not None and detected != kind:
                raise ImportFileError(IMPORT_KIND_MISMATCH.format(kind=kind, detected=detected,
                                                                  detected_ko=f"{IMPORT_KIND_KO.get(detected, detected)}({detected})"))
        else:
            try:
                kind = await asyncio.to_thread(detect_kind, p)
            except ValueError as e:
                raise ImportFileError(str(e)) from None
        if session and self.store.get_session(str(session)) is None:
            raise SessionNotFound(f"알 수 없는 캡처 세션: {session}")
        if responses and not Path(responses).expanduser().is_file():
            err = ImportFileError(IMPORT_MISSING.format(path=responses))
            err.status_code = 404
            raise err
        if force:
            return await self._import_and_record(p, kind, session, responses, None)
        sha = await asyncio.to_thread(_file_sha256, p)
        async with self._import_locks.setdefault(sha, asyncio.Lock()):     # 같은 파일을 동시에 가져오면 뒤의 요청은 앞의 가져오기가 남긴 기록을 본다 (건수 배가 방지)
            previous = self._previous_import(sha)
            if previous is not None and not session:
                note = IMPORT_DUPLICATE_NOTE.format(file=Path(str(previous.get("file") or "")).name or "-", ts=str(previous.get("ts") or "-"))
                if self.store.unsessioned_count():
                    note += IMPORT_DUPLICATE_SESSION_HINT.format(session=_import_session_hint(self._ingest_context(live=False)))
                self._log(f"트래픽 가져오기 건너뜀: {p.name} → {note}", "warn")
                return ImportReport(kind=kind, file=str(p), file_sha256=sha, notes=[note])
            return await self._import_and_record(p, kind, session, responses, previous)

    async def _import_and_record(self, p: Path, kind: str, session: str | None, responses: str | os.PathLike[str] | None,
                                 previous: dict[str, Any] | None) -> ImportReport:
        """파일을 읽어 적재하고 imports.json 에 남긴다. previous 는 같은 내용을 이미 가져온 기록이며, 있으면 세션 없는 기록만 session 에 넣는다."""
        report, _state = await self._run_import(p, kind, session=str(session) if session else None,
                                                responses=str(Path(responses).expanduser()) if responses else None,
                                                fresh=None if previous is None else set())
        if previous is not None:
            report.notes.insert(0, IMPORT_ASSIGN_NOTE.format(file=Path(str(previous.get("file") or "")).name or "-", ts=str(previous.get("ts") or "-"),
                                                             result=f"세션 없던 기록 {report.assigned}건을 {session} 에 넣음" if report.assigned
                                                             else "세션에 새로 넣은 기록 없음"))
        if report.kept:
            report.notes.append(IMPORT_KEPT_NOTE.format(n=report.kept))
        if report.assigned:                                    # 세션 구성이 바뀜 → 트리거 표와 무관하게 선언된 flow.* 점검 전부 재평가
            self._queue_pairs([(item_id, name) for item_id, names in self._flow_specs().items() for name in sorted(names)])
            self._publish_flows(force=True)
        if previous is not None:
            record = {k: v for k, v in previous.items() if k != "file"}
            record.update(imported=int(record.get("imported") or 0) + report.imported, assigned=int(record.get("assigned") or 0) + report.assigned)
            await asyncio.to_thread(self.store.set_import_record, str(previous["file"]), record)
            return report
        sha = report.file_sha256
        try:
            st = p.stat()
            record = {"size": st.st_size, "mtime": st.st_mtime_ns, "sha256": sha, "kind": kind, "imported": report.imported,
                      "assigned": report.assigned, "merged": report.merged, "invalid": report.invalid, "ts": iso(self.clock.now())}
            if kind == "burp_log" and _state.get("offset") is not None:
                record.update(offset=_state["offset"], request_index=_state.get("request_index", 0))
            await asyncio.to_thread(self.store.set_import_record, str(p.resolve()), record)
        except OSError:
            pass
        return report

    def _previous_import(self, sha: str) -> dict[str, Any] | None:
        """imports.json 에 같은 sha256 으로 가져오기를 마친 기록(경로 무관)이 있으면 그 기록 (오류·건너뜀 기록은 제외)."""
        if not sha:
            return None
        for record in self.store.import_records():
            if (record.get("sha256") == sha and not record.get("error") and not record.get("skipped")
                    and (record.get("imported") is not None or record.get("merged") is not None)):
                return record
        return None

    async def _run_import(self, path: Path, kind: str, *, session: str | None, responses: str | None, offset: int = 0,
                          start_index: int = 0, complete_only: bool = False, require_response: bool = False, ts_shift: float = 0.0,
                          source_tool: str | None = None, fresh: set[str] | None = None) -> tuple[ImportReport, dict[str, Any]]:
        loop = asyncio.get_running_loop()
        out_q: asyncio.Queue = asyncio.Queue()
        cancel = threading.Event()
        ctx = self._ingest_context(live=False)
        report = ImportReport(kind=kind, file=str(path))
        started = self.clock.monotonic()

        def emit(item: tuple[str, Any]) -> None:
            loop.call_soon_threadsafe(out_q.put_nowait, item)

        def worker() -> None:
            try:
                result = self._import_worker(path, kind, ctx, cancel, emit, session=session, responses=responses, offset=offset,
                                             start_index=start_index, complete_only=complete_only, require_response=require_response,
                                             ts_shift=ts_shift, source_tool=source_tool)
                emit(("done", result))
            except BaseException as e:  # noqa: BLE001 - 스레드 예외는 루프로 넘긴다
                emit(("error", e))

        thread_task = asyncio.ensure_future(asyncio.to_thread(worker))

        async def consume() -> dict[str, Any]:
            while True:
                tag, payload = await out_q.get()
                if tag == "batch":
                    self._append_flows(payload, report, fresh)
                elif tag == "done":
                    return payload
                else:
                    raise payload

        result: dict[str, Any] = {}
        try:
            result = await asyncio.wait_for(consume(), timeout=self.import_timeout)
        except asyncio.TimeoutError:
            cancel.set()
            while not out_q.empty():
                tag, payload = out_q.get_nowait()
                if tag == "batch":
                    self._append_flows(payload, report, fresh)
                elif tag == "done":
                    result = payload
            report.notes.append(IMPORT_TIMEOUT_NOTE.format(s=int(self.import_timeout)))
        except (ImportTooLarge, ImportRejected, ImportUnavailable) as e:
            cancel.set()
            raise ImportFileError(str(e)) from None
        except (ValueError, OSError) as e:
            cancel.set()
            raise ImportFileError(f"{IMPORT_KIND_KO.get(kind, kind)} 해석 실패: {path.name} ({e})") from None
        finally:
            if not thread_task.done():
                if cancel.is_set():                  # 취소된 파서 스레드는 다음 확인 지점에서 끝난다: stop() 이 잠시 기다리도록 등록
                    self._tasks.add(thread_task)
                    thread_task.add_done_callback(self._tasks.discard)
                else:
                    await thread_task
        report.file_sha256 = str(result.get("file_sha256") or "")
        report.invalid += int(result.get("invalid") or 0)
        report.skipped += int(result.get("skipped") or 0)
        for note in result.get("notes") or []:
            if note not in report.notes:
                report.notes.append(note)
        if report.invalid and fresh is None:
            self.store.note_invalid(report.invalid)
        self.store.note_import()
        elapsed = max(0.0, self.clock.monotonic() - started)
        report.elapsed_s = round(elapsed, 3)
        if elapsed > SLOW_IMPORT_S:
            note = IMPORT_SLOW_NOTE.format(file=path.name, s=int(elapsed))
            report.notes.append(note)
            self._log(note, "warn")
        self._log(IMPORT_LOG.format(file=path.name, imported=report.imported, assigned=f"세션에 넣음 {report.assigned}, " if report.assigned else "",
                                    merged=report.merged, invalid=report.invalid))
        return report, {"offset": result.get("offset"), "request_index": result.get("request_index")}

    def _import_worker(self, path: Path, kind: str, ctx: dict[str, Any], cancel: threading.Event, emit: Callable[[tuple[str, Any]], None],
                       *, session: str | None, responses: str | None, offset: int, start_index: int, complete_only: bool,
                       require_response: bool, ts_shift: float = 0.0, source_tool: str | None = None) -> dict[str, Any]:
        """스레드: 파일 해시 → 파서 → 플로우 마무리 → 200건 단위 전달. 세션 미지정이면 시각 창 → 활성 세션 → 없음 순으로 배정.

        ts_shift(초)는 시뮬레이션 가져오기의 시각 재배치, source_tool 은 출처 도구 표기 덮어쓰기용이다."""
        notes: list[str] = []
        invalid = skipped = 0
        first_invalid: str | None = None
        assigned = {"window": 0, "active": 0, "none": 0, "explicit": 0}
        batch: list[Flow] = []
        last_offset: int | None = None
        last_index: int | None = None
        http2 = False
        file_sha = _file_sha256(path)
        iterator = iter_import(path, kind, max_mb=int(self.config.import_max_mb), responses=responses, offset=offset,
                               complete_only=complete_only, start_index=start_index, require_response=require_response)
        while True:
            if cancel.is_set():
                break
            try:
                fd = next(iterator)
            except StopIteration:
                break
            except (ImportTooLarge, ImportRejected, ImportUnavailable):
                raise
            except Exception as e:  # noqa: BLE001 - 파서 생성기 자체의 예외는 생성기를 끝낸다 → 그 지점까지 가져오고 1건 무효로 센다
                invalid += 1
                first_invalid = first_invalid or f"{type(e).__name__}: {e}"[:240]
                break
            extra = (fd.get("source") or {}).get("extra") or {}
            if isinstance(extra.get("offset_end"), int):
                last_offset = int(extra["offset_end"])
            if isinstance(extra.get("request_index"), int):
                last_index = int(extra["request_index"])
            if is_invalid_entry(fd):                  # 파서가 넘긴 항목 단위 해석 실패 표지 (다음 항목은 계속)
                invalid += 1
                first_invalid = first_invalid or str(fd.get("reason") or "")
                continue
            if str(extra.get("start_line_version") or "").upper().startswith("HTTP/2"):
                http2 = True
            if ts_shift:
                fd = _shift_times(fd, ts_shift)
            if source_tool:
                fd["source"] = dict(fd.get("source") or {}, tool=source_tool)
            try:
                flow = self._finish_flow(fd, ctx, explicit_session=session)
            except Exception:  # noqa: BLE001
                invalid += 1
                continue
            if flow is None:
                skipped += 1
                continue
            how = getattr(flow, "assigned_by", None) or ("explicit" if session else "none")
            assigned[how] = assigned.get(how, 0) + 1
            batch.append(flow)
            if len(batch) >= IMPORT_BATCH:
                emit(("batch", batch))
                batch = []
                time.sleep(0)
        if batch:
            emit(("batch", batch))
        if kind == "burp_log":
            notes.append(BURP_LOG_NOTE)
        if kind == "burp_xml" and http2:
            notes.append(BURP_XML_HTTP2_NOTE)
        if invalid and first_invalid:
            notes.append(IMPORT_INVALID_NOTE.format(n=invalid, reason=first_invalid))
        if not session and (assigned["window"] or assigned["active"] or assigned["none"]):
            active = ctx.get("active") or "-"
            note = (f"세션 미지정 → 시각 기준 배정 {assigned['window']}건, 활성 세션 {active} 배정 {assigned['active']}건, "
                    f"세션 없음 {assigned['none']}건")
            if assigned["none"]:
                note += IMPORT_UNSESSIONED_HINT.format(session=_import_session_hint(ctx))
            notes.append(note)
        return {"file_sha256": file_sha, "invalid": invalid, "skipped": skipped, "notes": notes, "offset": last_offset,
                "request_index": last_index}

    # ------------------------------------------------------------------ 감시 디렉터리
    async def _watch_loop(self) -> None:
        watch_dir = Path(str(self.config.watch_dir))
        self._watch_stop = asyncio.Event()
        wf = _load_watchfiles()
        if wf is not None and watch_dir.is_dir():
            try:
                async for _changes in wf.awatch(str(watch_dir), stop_event=self._watch_stop, debounce=400, step=50, rust_timeout=1000):
                    if self._stopping:
                        return
                    self._watch_dirty = True
                return
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - inotify 한도 초과 등
                if self._stopping:
                    return
                self._log(f"트래픽 감시(watchfiles) 실패 ({type(e).__name__}: {e}) → mtime 폴링으로 전환", "warn")
        while not self._stopping:
            await asyncio.sleep(self.watch_poll_interval)
            self._watch_dirty = True

    def _watch_candidates(self) -> list[Path]:
        watch_dir = Path(str(self.config.watch_dir or ""))
        if not self.config.watch_dir or not watch_dir.is_dir():
            return []
        out: list[Path] = []
        for entry in sorted(watch_dir.iterdir()):
            if entry.is_file() and not entry.name.startswith(".") and any(fnmatch.fnmatch(entry.name.lower(), p) for p in IMPORT_PATTERNS):
                out.append(entry)
        return out

    @staticmethod
    def _responses_sibling(path: Path) -> Path | None:
        name = path.name
        low = name.lower()
        if "request" not in low:
            return None
        idx = low.index("request")
        candidate = path.with_name(name[:idx] + ("Response" if name[idx].isupper() else "response") + name[idx + len("request"):])
        if candidate.is_file():
            return candidate
        alt = path.with_name(low.replace("request", "response"))
        return alt if alt.is_file() else None

    async def _scan_watch_dir(self) -> list[ImportReport]:
        """감시 디렉터리 1회 검사: 3초 이상 변하지 않은 새·증가 파일을 가져온다 (imports.json 으로 재가져오기 방지)."""
        if self._watch_busy:
            return []
        self._watch_busy = True
        reports: list[ImportReport] = []
        try:
            now = self.clock.monotonic()
            for path in await asyncio.to_thread(self._watch_candidates):
                try:
                    st = path.stat()
                except OSError:
                    continue
                key = str(path.resolve())
                prev = self._watch_state.get(key)
                sig = (st.st_size, st.st_mtime_ns)
                if prev is None or (prev[0], prev[1]) != sig:
                    self._watch_state[key] = (sig[0], sig[1], now)
                    continue
                if now - prev[2] < WATCH_QUIET_S:
                    continue
                report = await self._watch_import(path, st.st_size, st.st_mtime_ns)
                if report is not None:
                    reports.append(report)
        finally:
            self._watch_busy = False
        return reports

    async def _watch_import(self, path: Path, size: int, mtime_ns: int) -> ImportReport | None:
        key = str(path.resolve())
        record = self.store.import_record(key) or {}
        if record.get("size") == size and record.get("mtime") == mtime_ns and not record.get("error_retry"):
            return None
        try:
            kind = record.get("kind") or await asyncio.to_thread(detect_kind, path)
        except ValueError:
            if key not in self._watch_logged:
                self._watch_logged.add(key)
                self._log(f"트래픽 감시: 형식 판별 불가 → 건너뜀 ({path.name})")
            self.store.set_import_record(key, {"size": size, "mtime": mtime_ns, "kind": None, "skipped": True, "ts": iso(self.clock.now())})
            return None
        if kind is None:
            return None
        tail = kind in ("burp_log", "mitm")
        if kind == "burp_log" and "response" in path.name.lower() and "request" not in path.name.lower():
            return None                                   # 응답 파일은 요청 파일과 짝지어 읽는다
        offset = int(record.get("offset") or 0) if tail else 0
        start_index = int(record.get("request_index") or 0) if tail else 0
        if tail and size < offset:
            offset = start_index = 0                      # 파일이 새로 쓰였다 (잘림·교체)
        if tail and size == offset:
            self.store.set_import_record(key, dict(record, size=size, mtime=mtime_ns))
            return None
        sha = await asyncio.to_thread(_file_sha256, path)
        if not tail and record.get("sha256") == sha:
            self.store.set_import_record(key, dict(record, size=size, mtime=mtime_ns))
            return None
        responses = self._responses_sibling(path) if kind == "burp_log" else None
        try:
            report, state = await self._run_import(path, kind, session=None, responses=str(responses) if responses else None,
                                                   offset=offset, start_index=start_index, complete_only=tail,
                                                   require_response=responses is not None)
        except ImportFileError as e:
            if key not in self._watch_logged:
                self._watch_logged.add(key)
                self._log(f"트래픽 감시 가져오기 실패: {path.name} → {e}", "warn")
            self.store.set_import_record(key, {"size": size, "mtime": mtime_ns, "sha256": sha, "kind": kind, "error": str(e),
                                               "ts": iso(self.clock.now())})
            return None
        new_record = {"size": size, "mtime": mtime_ns, "sha256": sha, "kind": kind, "imported": int(record.get("imported") or 0) + report.imported,
                      "merged": report.merged, "invalid": report.invalid, "ts": iso(self.clock.now())}
        if tail:
            new_record["offset"] = state.get("offset") if state.get("offset") is not None else offset
            new_record["request_index"] = state.get("request_index") if state.get("request_index") is not None else start_index
        self.store.set_import_record(key, new_record)
        return report

    # ------------------------------------------------------------------ 주기 작업
    async def _tick_loop(self) -> None:
        while not self._stopping:
            await asyncio.sleep(self.tick_interval)
            try:
                self._tick()
            except Exception as e:  # noqa: BLE001
                self._log_once(f"tick:{type(e).__name__}", f"트래픽 서비스 주기 작업 오류: {type(e).__name__}: {e}", "warn")

    def _tick(self) -> None:
        """주기 작업 (루프 스레드, 빠름): 우회 구간·시각 차이·정적 호스트 갱신, 트리거 발사, WS 발행, 경고 로그, flush·감시·샘플링 예약."""
        now = self.clock.monotonic()
        self._poll_bypass()
        self._poll_skew()
        self._refresh_static()
        self._fire_due_triggers()
        if self._pending_rows and now - self._last_ws >= WS_INTERVAL_S:
            self._publish_flows()
        warning = self._warning() if self._unsessioned_seen else None
        if warning and (self._last_warning_log is None or now - self._last_warning_log >= WARN_INTERVAL_S):
            self._last_warning_log = now
            self._log(warning, "warn")
        if self.store.save_due() and not self._flushing:
            self._flushing = True
            self._spawn(self._flush_store())
        if self.config.watch_dir and self._watch_dirty and not self._watch_busy:
            self._watch_dirty = False
            self._spawn(self._scan_watch_dir())
        elif self.config.watch_dir and self._watch_state and not self._watch_busy and now - self._last_watch_scan >= WATCH_QUIET_S:
            self._last_watch_scan = now
            self._spawn(self._scan_watch_dir())
        self._maybe_poll_hooks(now)
        self._maybe_lookup_sockets(now)
        if self.config.foreground_sampler:
            self._maybe_sample(now)

    async def _flush_store(self) -> None:
        try:
            await asyncio.to_thread(self.store.save)
        except Exception as e:  # noqa: BLE001
            if not self._flush_failing:
                self._log(f"트래픽 기록 저장 실패 ({savefile.reason(e)}) → 파일을 연 프로그램 종료, 쓰기 권한·디스크 공간 확인 (저장될 때까지 다시 시도)", "warn")
            self._flush_failing = True
        else:
            if self._flush_failing:
                self._log("트래픽 기록 저장 재개 → 저장하지 못한 기록까지 저장")
            self._flush_failing = False
        finally:
            self._flushing = False

    def _ws_stats(self) -> dict[str, Any]:
        stats = self.stats()
        return {"flows": stats["flows"], "hosts": stats["hosts"], "tls_failed": stats["tls_failed"], "cleartext": stats["cleartext"],
                "sensitive": stats["sensitive"], "active_session": stats["active_session"], "last_ts": stats["last_ts"],
                "unsessioned": stats["unsessioned"], "warning": stats["warning"]}

    def _publish_flows(self, force: bool = False) -> None:
        """WS flows 이벤트: 모인 신규 행(최신 50건)과 통계. force 면 행이 없어도 통계만 발행."""
        if not self._pending_rows and not force:
            return
        rows = self._pending_rows[-WS_BATCH_LIMIT:]
        self._pending_rows = []
        self._last_ws = self.clock.monotonic()
        self._publish({"type": "flows", "ts": iso(self.clock.now()), "added": rows, "stats": self._ws_stats()})

    def _poll_bypass(self) -> None:
        names = {str(n) for n in (self._bridge_call("active_bypass", []) or [])}
        now = float(self.clock.now())
        for name in list(self._bypass_open):
            if name not in names:
                start = self._bypass_open.pop(name)
                self._bypass_intervals.append((start, now, name))
        for name in names:
            if name not in self._bypass_open:
                self._bypass_open[name] = now
        if len(self._bypass_intervals) > BYPASS_INTERVALS_KEEP:
            del self._bypass_intervals[:-BYPASS_INTERVALS_KEEP]
        self._bypass_intervals = [iv for iv in self._bypass_intervals if iv[1] is not None] + \
            [(start, None, name) for name, start in self._bypass_open.items()]

    def bypass_intervals(self) -> list[tuple[float, float | None, str]]:
        """우회(technique) 스크립트 활성 구간 [(시작, 끝|None, 이름)] (서버 시각)."""
        return list(self._bypass_intervals)

    def _poll_skew(self) -> None:
        skew = self._bridge_call("hook_skew_ms")
        if not isinstance(skew, (int, float)) or isinstance(skew, bool):
            return
        self.attributor.set_skew(int(skew))
        if abs(int(skew)) > SKEW_WARN_MS and not self._skew_warned:
            self._skew_warned = True
            self._log(SKEW_LOG.format(s=round(abs(int(skew)) / 1000.0, 1)), "warn")

    def _refresh_static(self, force: bool = False) -> None:
        """정적 점검 결과에서 앱 호스트(app_static)와 iOS 추적 도메인 선언을 모은다 (10초 주기, 루프 스레드)."""
        now = self.clock.monotonic()
        if not force and now - self._last_static < STATIC_REFRESH_S:
            return
        self._last_static = now
        states = getattr(self.bridge, "states", None) if self.bridge is not None else None
        if not states:
            return
        hosts: set[str] = set()
        declared: list[str] | None = None
        try:
            items = list(states.items())
        except Exception:  # noqa: BLE001
            return
        for item_id, st in items:
            results = _get(st, "results") or {}
            for name, result in list(results.items()):
                data = _get(result, "data") or {}
                evidence = _get(result, "evidence") or []
                if name == "ios.plist_ats":
                    hosts.update(str(d).lower().lstrip("*.") for d in (data.get("exception_domains") or []) if str(d).strip())
                elif name == "manifest.nsc":
                    for line in evidence:
                        hosts.update(m.lower() for m in _DOMAIN_TOKEN_RX.findall(str(line)))
                elif name == "source.grep" and item_id in ("NETWORK-01", "NETWORK-02"):
                    for line in evidence:
                        hosts.update(m.lower() for m in _URL_HOST_RX.findall(str(line)))
                elif name == "ios.privacy_manifest":
                    domains = data.get("tracking_domains")
                    if isinstance(domains, list):
                        declared = [str(d) for d in domains]
        cleaned = tuple(sorted(h for h in hosts if h and h not in STATIC_NOISE_HOSTS and "." in h and "*" not in h))
        self._static_hosts = cleaned
        if declared is not None:
            self._declared_domains = declared

    # ------------------------------------------------------------------ 귀속 상향 근거 (소켓 소유자 UID · WireGuard · 후킹 접속 조인)
    def _note_sources(self, attribution: dict[str, Any], previous: dict[str, Any] | None = None) -> None:
        """새로 생긴 근거 키를 세고(status 의 applied), 근거별 첫 적용을 1회 로그로 남긴다."""
        prev = previous or {}
        owner = attribution.get("socket_owner")
        if owner and not prev.get("socket_owner"):
            self._attr_counts["uid"] += 1
            pkg = ", ".join(owner.get("packages") or []) or "패키지 미상"
            port = str(owner.get("local") or "").rpartition(":")[2]
            if owner.get("match") in ("app", "shared"):
                level = ATTRIBUTION_KO.get(str(attribution.get("level")), str(attribution.get("level")))
                self._log_once("uid-first", UID_FIRST_LOG.format(uid=owner.get("uid"), pkg=pkg, level=level))
            elif owner.get("match") == "unknown":
                self._log_once(f"uid-unknown:{owner.get('uid')}", UID_UNKNOWN_LOG.format(port=port, uid=owner.get("uid")), "warn")
            else:
                self._log_once(f"uid-other:{owner.get('uid')}", UID_OTHER_LOG.format(port=port, uid=owner.get("uid"), pkg=pkg), "warn")
            wg = attribution.get("wireguard") or {}
            if wg.get("match") == "app" and owner.get("match") in ("other", "unknown"):
                self._log_once("wg-contradicted", WG_CONTRADICTED_LOG.format(port=port, uid=owner.get("uid"), pkg=pkg), "warn")
        if attribution.get("wireguard") and not prev.get("wireguard"):
            self._attr_counts["wireguard"] += 1
        hit = attribution.get("hook_match")
        if hit and not prev.get("hook_match"):
            self._attr_counts["hook"] += 1
        if hit and str(attribution.get("level")) in ("strong", "exact") and "socket_owner" not in attribution and "wireguard" not in attribution:
            self._log_once("hook-join-first", HOOK_JOIN_LOG.format(script=hit.get("script") or "-", target=hit.get("target") or "-",
                                                                   w=int(HOOK_JOIN_WINDOW_S)))

    def _apply_upgrade(self, flow: Flow, attribution: dict[str, Any]) -> bool:
        """늦게 도착한 근거로 저장 플로우의 귀속을 올린다 (FlowStore.upgrade_attribution: 낮추지 않음, jsonl 재기록). 임계(min_attribution)를
        넘어선 플로우는 §6.6 트리거 표를 다시 탄다 (호스트 목록 재평가 포함)."""
        before = dict(flow.attribution)
        updated = self.store.upgrade_attribution(flow.id, attribution)
        if updated is None:
            return False
        self._note_sources(updated.attribution, before)
        threshold = float(self.config.min_attribution)
        if float(before.get("score") or 0.0) < threshold <= float(updated.attribution.get("score") or 0.0):
            self._queue_pairs(sorted(self._trigger_pairs_for(updated, True)))
        return True

    def _uid_applicable(self, flow: Flow) -> bool:
        """소켓 소유자 조회가 의미 있는 플로우: Android·uid_lookup·캡처 세션 안의 실시간 플로우, 클라이언트 소스 포트가 있고 클라이언트 주소가
        루프백이 아님 (adb reverse·로컬 프록시는 기기 소켓과 이어지지 않음)."""
        if not self._uid_lookup_enabled() or flow.session is None or str((flow.source or {}).get("kind") or "live") != "live":
            return False
        client = flow.client or {}
        port = client.get("port")
        return (isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536 and bool(client.get("ip"))
                and not is_loopback_ip(client.get("ip")))

    def _uid_candidate(self, flow: Flow) -> bool:
        """조회 대기 등록 대상: 조회가 의미 있고 아직 소유자 근거가 없음 (WireGuard 선언 등 연결 단위가 아닌 근거로 exact 인 플로우도 측정
        소유자로 교차 확인)."""
        return self._uid_applicable(flow) and flow.attribution.get("socket_owner") is None

    def _awaits_socket(self, flow: Flow) -> bool:
        """소켓 소유자 근거를 기다리는 플로우 (후킹 조인 상향 보류): 조회가 의미 있고, 근거가 아직 없고, 조회 경로가 실패 상태가 아님."""
        return self._uid_error is None and self._uid_applicable(flow) and flow.attribution.get("socket_owner") is None

    def _maybe_lookup_sockets(self, now: float) -> None:
        if not self._uid_pending:
            return
        for fid, (registered, attempts) in list(self._uid_pending.items()):
            if attempts >= UID_ATTEMPTS or now - registered > UID_PENDING_TTL_S:
                self._drop_uid_pending(fid)                 # 기기 미연결·조회 실패 대기 중에도 만료는 진행 (보류한 후킹 조인 상향 해제)
        if not self._uid_pending or self._uid_busy or not self.device_connected or not self._uid_lookup_enabled():
            return
        if now < self._uid_retry_at or now - self._last_uid < UID_LOOKUP_INTERVAL_S:
            return
        self._last_uid = now
        self._uid_busy = True
        if self._spawn(self._lookup_sockets_once()) is None:
            self._uid_busy = False

    async def _lookup_sockets_once(self) -> None:
        """워커 스레드에서 소켓 표·패키지 표를 읽고 루프에서 대기 플로우에 적용한다. 실패는 30초 뒤 재시도 (경고는 사유별 1회).

        기기 식별 값(boot_id)이 이전 조회와 다르거나 재연결 뒤 확인할 수 없으면 대기 플로우를 먼저 해제하고 기기 단위 상태(uid 표·소켓
        관측)를 비운 뒤 새 표를 적용한다. 패키지 표를 다시 읽은 뒤에도 없는 앱 대역 uid 는 미확인(unknown)으로 확정한다."""
        started = self.clock.monotonic()
        try:
            result = await asyncio.to_thread(self._read_socket_owners)
        except Exception as e:  # noqa: BLE001 - adb 백엔드 예외도 조회 실패로 처리
            result = {"error": f"{type(e).__name__}: {e}"}
        finally:
            self._uid_busy = False
        if result.get("error"):
            self._uid_error = str(result["error"])
            self._uid_retry_at = self.clock.monotonic() + UID_RETRY_S
            template = UID_DENIED_LOG if "→" in self._uid_error else UID_FAIL_LOG     # 화살표를 겹치지 않음 (사실 → 판단 한 번)
            self._log_once(f"uid-fail:{self._uid_error}", template.format(err=self._uid_error, s=int(UID_RETRY_S)), "warn")
            return
        self._uid_error = None
        if result.get("reset"):
            # 재연결 뒤 조회: 재연결 전 등록분이 이전 연결의 플로우. 재연결 없는 boot_id 변경(기기 감시 주기 사이의 교체·재부팅): 이전 식별 값을
            # 확인한 조회 전 등록분 (그 뒤 등록분은 새 기기 표로 계속 조회)
            before = self._uid_reconnect_at if result.get("verify") else self._uid_identity_at
            self._reset_device_attribution(str(result["reset"]), before)
        self._uid_identity_at = started
        if result.get("verify"):
            self._uid_verify = False
        boot = result.get("boot_id")
        if boot or result.get("reset"):
            self._uid_boot = boot or None
        packages = result.get("packages")
        if packages:
            self.attributor.set_packages(packages, replace=True)
            missing = [int(u) for u in (result.get("queried") or ()) if not self.attributor.packages_for(int(u))]
            self.attributor.mark_unmapped(missing)
        elif packages is not None and not self.attributor.known_uids():
            self._log_once("uid-packages", UID_PACKAGES_LOG.format(s=int(UID_PACKAGES_RETRY_S)), "warn")
        self.attributor.add_socket_rows(float(result["ts"]), result.get("rows") or [])
        self._resolve_uid_pending()

    def _read_socket_owners(self) -> dict[str, Any]:
        """(워커 스레드) /proc/net/tcp·tcp6 + boot_id (shell, 안 되면 루트 셸) + 필요할 때 pm list packages -U →
        {rows, packages, ts, boot_id, reset, verify, queried} 또는 {error}.

        ts 는 소켓 표를 읽은 직후의 시각 (pm 30초·dumpsys 60초 시간 제한의 조회가 관측 시각을 미루지 않게). 패키지 표는 처음, 기기 변경·재연결
        확인 실패 뒤, 표에 없는 앱 uid 가 처음 보일 때(uid 별 즉시 1회), 그 밖의 미확인 uid 는 30초에 1회, 조회가 이어지면 300초마다 다시 읽고
        새 표로 해당 사용자 항목을 바꾼다 (다른 사용자 프로필 uid 는 --user N 으로)."""
        from ..deviceproxy import PER_USER_RANGE, android_package_uids, android_socket_table
        from .attribution import owning_app_uid
        adb = self._device_adb()
        verify = self._uid_verify
        table = android_socket_table(adb, access=self._uid_access)
        if table.get("error"):
            self._uid_access = None
            return {"error": table["error"]}
        ts = float(self.clock.now())
        self._uid_access = table.get("access")
        rows = list(table.get("rows") or [])
        boot = table.get("boot_id") or None
        previous = self._uid_boot
        has_state = bool(previous) or bool(self.attributor.known_uids())     # 비울 기기 단위 상태가 있는지 (첫 조회는 비교 대상 없음)
        reset: str | None = None
        if verify and has_state and boot is None:            # 재연결 뒤 식별 값을 읽을 수 없어 같은 기기인지 확인 불가
            reset = UID_DEVICE_UNVERIFIED
        elif has_state and boot != previous:                 # 식별 값이 바뀜 (읽히던 값이 사라지거나 새로 읽히는 경우 포함)
            reset = UID_DEVICE_CHANGED
        if reset:
            self._uid_refresh_tried = set()
            self._uid_packages_at = -1e9
        known = set() if reset else self.attributor.known_uids()
        unmapped = set() if reset else self.attributor.unmapped_uids()
        known_ids = {k % PER_USER_RANGE for k in known}
        owners = {owning_app_uid(r.get("uid")) for r in rows if r.get("inode")}       # 앱 uid, SDK 샌드박스 uid 는 소유 앱 uid
        unknown = {uid for uid in owners if uid is not None and uid not in known and uid % PER_USER_RANGE not in known_ids and uid not in unmapped}
        fresh = unknown - self._uid_refresh_tried
        mono = self.clock.monotonic()
        age = mono - self._uid_packages_at
        due = (bool(fresh) or (not known and age >= UID_PACKAGES_REFRESH_S) or (bool(unknown) and age >= UID_PACKAGES_REFRESH_S)
               or (bool(known) and age >= UID_PACKAGES_MAX_AGE_S))
        packages = None
        if due:
            self._uid_packages_at = mono
            self._uid_refresh_tried |= unknown
            packages = android_package_uids(adb, users={u // PER_USER_RANGE for u in unknown | known})
            if not packages and not known:              # 표를 한 번도 얻지 못함 → 짧은 간격으로 재조회 (그동안 socket_owner 는 판단 보류)
                self._uid_packages_at = mono - UID_PACKAGES_REFRESH_S + UID_PACKAGES_RETRY_S
        return {"rows": rows, "packages": packages, "ts": ts, "boot_id": boot, "reset": reset, "verify": verify,
                "queried": sorted(unknown) if due else []}

    def _resolve_uid_pending(self) -> None:
        """방금 읽은 소켓 표로 대기 플로우를 다시 귀속한다. 소유자 근거가 생긴 플로우·시도 3회·15초가 지난 플로우는 대기에서 빼고
        보류했던 WireGuard·후킹 조인 상향을 (연결 단위 근거와 어긋나지 않으면) 적용한다."""
        now = self.clock.monotonic()
        for fid in list(self._uid_pending):
            entry = self._uid_pending.get(fid)
            flow = self.store.get(fid)
            if entry is None or flow is None:
                self._uid_pending.pop(fid, None)
                continue
            entry[1] += 1
            upgraded = self.attributor.upgrade(flow, hold=True)
            if upgraded is not None:
                self._apply_upgrade(flow, upgraded)
            if (upgraded is not None and upgraded.get("socket_owner") is not None) or entry[1] >= UID_ATTEMPTS or now - entry[0] > UID_PENDING_TTL_S:
                self._drop_uid_pending(fid)

    def _drop_uid_pending(self, flow_id: str) -> None:
        """조회 대기 종료(만료·밀려남·기기 변경·stop): 대기에서 빼고 보류한 상향을 적용한다 (소켓 근거가 다른 앱을 가리키면 근거만 유지)."""
        self._uid_pending.pop(flow_id, None)
        flow = self.store.get(flow_id)
        if flow is None:
            return
        upgraded = self.attributor.upgrade(flow, hold=False)
        if upgraded is not None:
            self._apply_upgrade(flow, upgraded)

    def _maybe_poll_hooks(self, now: float) -> None:
        """후킹 접속 기록 수집: 후킹 서비스 메모리 버퍼(set_hook_events 로 연결한 함수, 없으면 브리지 hook_events())를 0.5초마다 읽고, 둘 다
        없으면 현재 후킹 세션의 증적 jsonl 을 이어 읽는다(1초, 병합 관측은 count 줄의 마지막 시각만 보임)."""
        if self.bridge is None:
            return
        fn = self._hook_events_fn or getattr(self.bridge, "hook_events", None)
        if now - self._last_hook_poll < (HOOK_POLL_S if callable(fn) else HOOK_TAIL_POLL_S):
            return
        self._last_hook_poll = now
        session = self._bridge_call("hook_session_id")
        session = str(session) if session else None
        if session != self._hook_session:
            self._hook_session = session
            self._hook_feed.reset()
            self._hook_tail = {}
        if callable(fn):
            self._poll_hook_memory(fn, session)
        elif session and self.evidence_dir and not self._hook_tail_busy and _HOOK_SESSION_RX.match(session) and ".." not in session:
            self._hook_tail_busy = True
            if self._spawn(self._tail_hook_evidence(session)) is None:
                self._hook_tail_busy = False

    def _poll_hook_memory(self, fn: Callable[..., Any], session: str | None) -> None:
        try:
            events = fn(list(HOOK_JOIN_SCRIPTS), 0, kinds=("evidence",), limit=20000)
        except Exception as e:  # noqa: BLE001 - 후킹 서비스 상태 오류가 트래픽 수집을 막지 않게
            self._log_once("hook-events", f"후킹 관측 조회 오류: {type(e).__name__}: {e} → 후킹 접속 조인 일시 중지", "warn")
            return
        self._hook_source = "memory"
        times: list[float] = []
        for ev in events or []:
            times.extend(self._hook_feed.ingest(ev, session=session))
        if times:
            self._rejoin_hook_window(min(times), max(times))

    async def _tail_hook_evidence(self, session: str) -> None:
        try:
            found, lines = await asyncio.to_thread(self._read_hook_tail, session)
        except Exception as e:  # noqa: BLE001
            found, lines = False, []
            self._log_once("hook-tail", f"후킹 증적 읽기 오류: {type(e).__name__}: {e} → 후킹 접속 조인 일시 중지", "warn")
        finally:
            self._hook_tail_busy = False
        if session != self._hook_session:
            return                                     # 읽는 사이 후킹 세션이 바뀌면 이전 세션 줄은 버린다
        if found:
            self._hook_source = "evidence"
        times: list[float] = []
        for line in lines:
            times.extend(self._hook_feed.ingest(line, session=session))
        if times:
            self._rejoin_hook_window(min(times), max(times))

    def _read_hook_tail(self, session: str) -> tuple[bool, list[dict[str, Any]]]:
        """(워커 스레드) evidence_dir/hooks/<세션>/network_apis_*.jsonl 의 새 줄 (파일별 바이트 위치부터, 끝의 완성되지 않은 줄은 다음 폴링).
        → (파일 존재 여부, 줄 사전 목록). 파일이 줄어들면(새 기록) 처음부터 다시 읽는다."""
        base = Path(str(self.evidence_dir)) / "hooks" / session
        found = False
        out: list[dict[str, Any]] = []
        for name in HOOK_JOIN_SCRIPTS:
            path = base / f"{name}.jsonl"
            try:
                size = path.stat().st_size
            except OSError:
                continue
            found = True
            key = str(path)
            offset = self._hook_tail.get(key, 0)
            if size < offset:
                offset = 0
            if size == offset:
                continue
            with open(path, "rb") as fo:
                fo.seek(offset)
                data = fo.read(min(size - offset, HOOK_TAIL_READ_MAX))
            cut = data.rfind(b"\n")
            if cut < 0:
                self._hook_tail[key] = offset + (len(data) if len(data) >= HOOK_TAIL_READ_MAX else 0)   # 줄바꿈 없는 거대 줄은 건너뜀
                continue
            self._hook_tail[key] = offset + cut + 1
            for raw in data[:cut + 1].splitlines():
                try:
                    rec = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
        return found, out

    def _rejoin_hook_window(self, lo: float, hi: float) -> None:
        """새 후킹 기록의 시각 범위(± 조인 창) 안 저장 플로우를 다시 귀속한다 (후킹 근거가 아직 없는 플로우, 최대 REJOIN_LIMIT 건)."""
        try:
            _total, flows = self.store.query(since=lo - HOOK_JOIN_WINDOW_S, until=hi + HOOK_JOIN_WINDOW_S, limit=REJOIN_LIMIT)
        except Exception:  # noqa: BLE001
            return
        for flow in flows:
            if flow.attribution.get("hook_match") is not None:
                continue
            upgraded = self.attributor.upgrade(flow, hold=flow.id in self._uid_pending)
            if upgraded is not None:
                self._apply_upgrade(flow, upgraded)

    # ------------------------------------------------------------------ 전면 앱 샘플러 (선택)
    def _maybe_sample(self, now: float) -> None:
        if self._sampler_busy or self._sampler_failed or not self.device_connected or now - self._last_sample < SAMPLER_INTERVAL_S:
            return
        if self.store.active_session() is None:
            return
        if self.platform != "android":
            self._log_once("sampler-ios", SAMPLER_IOS_NOTE)
            return
        self._last_sample = now
        self._sampler_busy = True
        self._spawn(self._sample_once())

    async def _sample_once(self) -> None:
        try:
            app = await asyncio.to_thread(self._read_foreground)
            if app is not None:
                self.attributor.add_sample(float(self.clock.now()), app)
        except Exception as e:  # noqa: BLE001
            self._sampler_failed = True
            self._log(SAMPLER_FAIL_LOG.format(err=f"{type(e).__name__}: {e}"), "warn")
        finally:
            self._sampler_busy = False

    def _read_foreground(self) -> str | None:
        return parse_foreground(self._device_adb().shell("dumpsys activity activities", timeout=5))

    def _device_adb(self) -> Any:
        """기기 adb 백엔드 (주입값, 없으면 target.device 로 지연 생성: 샘플러·소켓 소유자 조회를 쓸 때만, 시뮬레이션 기기는 증적 디렉터리 상태 공유)."""
        adb = self.adb
        if adb is None:
            from ..checks.demo import make_adb
            adb = self.adb = make_adb(getattr(self.target, "device", None), evidence_dir=self.evidence_dir)
        return adb


__all__ = ["FlowService", "pin_bypass_name", "INGEST_QUEUE_MAX", "WS_BATCH_LIMIT", "WS_INTERVAL_S",
           "TRIGGER_DEBOUNCE_S", "TRIGGER_TABLE", "PINNING_TRIGGERS", "HOSTS_TRIGGERS", "IMPORT_BATCH", "WATCH_QUIET_S", "QUEUE_FULL",
           "IMPORT_SCOPE_ERROR", "IMPORT_MISSING", "IMPORT_TIMEOUT_NOTE", "IMPORT_SLOW_NOTE", "IMPORT_LOG", "IMPORT_DUPLICATE_NOTE",
           "IMPORT_UNSESSIONED_HINT", "IMPORT_SESSION_ID_FALLBACK", "IMPORT_KIND_MISMATCH", "RESUME_ID_HINT", "RESUME_NO_SESSION_HINT",
           "TRUST_MISMATCH_LOG", "SKEW_LOG", "AUTO_SESSION_NAME",
           "CA_AUTO_REJECT", "SAMPLER_IOS_NOTE", "TWEAK_GLOBS", "PINNING_ITEMS", "APPEND_SLICE", "parse_foreground",
           "UID_LOOKUP_INTERVAL_S", "UID_ATTEMPTS", "UID_PENDING_TTL_S", "UID_RETRY_S", "UID_PACKAGES_RETRY_S", "HOOK_POLL_S",
           "HOOK_TAIL_POLL_S", "UID_FAIL_LOG", "UID_DENIED_LOG", "UID_PACKAGES_LOG", "UID_FIRST_LOG", "UID_OTHER_LOG", "UID_UNKNOWN_LOG",
           "UID_DEVICE_RESET_LOG", "UID_DEVICE_CHANGED", "UID_DEVICE_UNVERIFIED", "UID_PACKAGES_REFRESH_S", "UID_PACKAGES_MAX_AGE_S",
           "UID_PENDING_MAX", "WG_SETUP_LOG", "WG_APP_RESULT", "WG_SHARED_RESULT", "WG_MISSING_RESULT", "WG_IOS_LOG", "WG_CONTRADICTED_LOG",
           "HOOK_JOIN_LOG"]
