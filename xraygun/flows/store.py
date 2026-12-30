"""플로우 저장소 (DESIGN §6.2): 메모리 링·색인·중복 병합·jsonl 영속화·본문 파일·캡처 세션·통계.

- 메모리: 삽입 순서 링(id, maxlen=traffic.max_flows) + by_id 사전 + 호스트 인벤토리(세션별 내역 포함). 병합은 기록 시 복사(copy-on-write)
  로 수행해 플러그인 스레드가 받은 사본이 바뀌지 않는다. 쓰기는 이벤트 루프, 읽기는 플러그인 워커 스레드에서 잠금(RLock) 아래 복사한다.
- 영속화(traffic.persist): evidence_dir/flows/flows.jsonl (첫 줄 {"schema": "xraygun.flows/1", "created"}), 0.5초/100줄 단위 flush,
  256MB 에서 flows.<n>.jsonl 로 회전(5세대 보관), 본문 파일 flows/bodies/<k[:2]>/<k>.txt(mask_mode 를 적용한 전체 본문, k = 그 본문의 서버 계산
  SHA-256 → 내용 주소·중복 제거, 수집 이벤트의 sha256 은 파일 이름에 쓰지 않음),
  flows/sessions.json (schema xraygun.sessions/1), flows/imports.json (감시 디렉터리 재가져오기 방지·tail 오프셋).
- 세션: 한 번에 하나만 활성. 자동 세션(auto)은 새 세션 시작·재개 시 replaced 로 종료되고, 점검자 세션이 활성이면 409.
  재시작 시 열린 채로 남은 세션(강제 종료)은 서버가 마지막으로 남긴 시각(sessions.json 의 seen)에 server-stop 으로 닫는다. 서버가 꺼져 있던
  시간은 관측 시간이 아니다.
- 선택자: snapshot_for(None) = 모든 플로우, 'unsessioned' = 세션 없는 플로우, id 또는 id 목록 = 해당 세션.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import re
import threading
import time
from collections import deque
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Iterator

from .. import savefile
from .hosts import match_host, normalize_host
from .model import (ATTRIBUTION_EVIDENCE_KEYS, CA_TRUST_VALUES, ENDED_REASONS, EVIDENCE_SUBDIR, FLOWS_FILE, FLOWS_SCHEMA, MARKER_KINDS,
                    SESSIONS_SCHEMA, WEBSOCKET_SAMPLE_LIMIT, CaptureSession, Flow, FlowQueryError, SessionConflict, SessionNotFound,
                    SessionRequestError, iso, merge_attribution, new_session_id, parse_iso, valid_session_id)

ROTATE_BYTES = 256 * 1024 * 1024
KEEP_GENERATIONS = 5
FLUSH_INTERVAL_S = 0.5
FLUSH_LINES = 100
MAX_SENSITIVE_HITS = 30
MAX_JWT = 10
IMPORTS_SCHEMA = "xraygun.imports/1"
SESSIONS_FILE = "sessions.json"
SEEN_INTERVAL_S = 10.0                 # 활성 세션의 마지막 확인 시각(seen)을 다시 적는 주기
IMPORTS_FILE = "imports.json"
BODIES_DIR = "bodies"
BODY_REF_RX = re.compile(r"flows/bodies/[0-9a-f]{2}/[0-9a-f]{64}\.txt")
FIRST_PARTY_CLASSES = ("first_party", "app_static")
SESSION_UPDATE_FIELDS = ("name", "ca_trust", "tls_floor_lowered", "tweaks", "notes", "proxy_reachable", "ca_hash", "ca_fingerprint",
                         "hook_session_id", "skew_ms", "bypass_active", "device", "app", "platform", "proxy", "transport")
NO_ACTIVE_SESSION = "진행 중인 캡처 세션 없음 → xraygun flows session start"
RESTORE_LOG = "트래픽 복원: {n}건 (flows.jsonl)"
QUERY_TIME_ERROR = "{key} 값 형식 오류: {value} → ISO 8601 또는 epoch 초"
_LINE_ID_RX = re.compile(r'^\s*\{\s*"id"\s*:\s*"([^"\\]+)"')
PRUNE_LOG = "트래픽 본문 저장소 정리: {n}개 {mb}MB 회수"


class _SystemClock:
    def now(self) -> float:
        return time.time()

    def monotonic(self) -> float:
        return time.monotonic()


def _counters() -> dict[str, Any]:
    return {"count": 0, "decrypted": 0, "tls_failed": 0, "cleartext": 0, "sensitive": 0, "first_ts": None, "last_ts": None}


def _flow_flags(flow: Flow) -> dict[str, bool]:
    return {"decrypted": "decrypted" in flow.tags, "tls_failed": flow.kind == "tls_failed",
            "cleartext": "cleartext" in flow.tags or "ws_cleartext" in flow.tags, "sensitive": bool(flow.sensitive_hits or flow.markers)}


def _dedupe_list(items: Iterable[Any], limit: int | None = None) -> list[Any]:
    out: list[Any] = []
    for item in items:
        if item not in out:
            out.append(item)
            if limit is not None and len(out) >= limit:
                break
    return out


def _as_ts(value: Any) -> float | None:
    """epoch 초(숫자·숫자 문자열) 또는 ISO 8601 → epoch 초."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        return parse_iso(text)


def copy_flow(flow: Flow) -> Flow:
    """읽기용 사본: 목록·사전 필드를 한 단계 복사해 호출자가 바꿔도 저장소 원본이 변하지 않게 한다 (본문 사전은 얕은 사본)."""
    out = copy.copy(flow)
    out.tags = list(flow.tags)
    out.markers = list(flow.markers)
    out.sensitive_hits = list(flow.sensitive_hits)
    out.bypass_active = list(flow.bypass_active)
    out.jwt = [dict(j) for j in flow.jwt]
    out.attribution = dict(flow.attribution, methods=list(flow.attribution.get("methods") or []))
    out.source = dict(flow.source)
    out.client = dict(flow.client)
    out.server = dict(flow.server)
    out.extra = dict(flow.extra or {})
    for side in ("request", "response"):
        message = getattr(flow, side)
        if message is not None:
            message = dict(message)
            if isinstance(message.get("body"), dict):
                message["body"] = dict(message["body"])
            setattr(out, side, message)
    if flow.websocket is not None:
        out.websocket = dict(flow.websocket, samples=[dict(x) for x in flow.websocket.get("samples") or []])
    out.full_bodies = {}
    return out


def merge_flows(old: Flow, new: Flow, *, recount: bool = True) -> Flow:
    """중복 플로우 병합 (기록 시 복사): count·ts_end·귀속·태그·마커·민감 발췌·JWT·우회 목록 합치기, websocket_message 는 메시지 블록 갱신.

    세션 없이 저장한 기록은 새 쪽의 세션과 그 세션의 CA 신뢰 상태를 받는다. 이미 세션에 있는 기록은 세션을 바꾸지 않는다.
    recount=False 는 이미 가져온 파일을 다시 읽은 경우로, 같은 요청이므로 count 와 websocket 표본을 더하지 않는다.

    가려 저장한 기록과 같은 플로우가 원문(off)으로 다시 들어오면 메시지·발췌·JWT 는 원문 쪽만 남긴다 (mask_mode 변경 뒤 다시 가져온 파일)."""
    if (new.mask_mode == "off" and old.mask_mode != "off" and new.request is not None and new.update_kind != "websocket_message"
            and (new.response is not None or old.response is None)):
        old = copy.copy(old)
        old.request, old.response, old.error = new.request, new.response, new.error or old.error
        old.sensitive_hits, old.jwt, old.mask_mode = [], [], "off"
        if new.websocket is not None:
            old.websocket = dict(old.websocket or {}, samples=[])
    merged = copy.copy(old)
    merged.full_bodies = {}
    merged.update_kind = None
    if old.session is None and new.session:
        merged.session, merged.ca_trust = new.session, new.ca_trust
    if recount and new.update_kind != "websocket_message":
        merged.count = int(old.count or 1) + max(1, int(new.count or 1))
    ends = [t for t in (old.ts_end, new.ts_end) if isinstance(t, (int, float))]
    if new.update_kind != "websocket_message" and new.request is None and isinstance(new.ts, (int, float)):
        ends.append(float(new.ts))            # tls_ok 카운터 등: 마지막 발생 시각
    merged.ts_end = max(ends) if ends else old.ts_end
    merged.attribution = merge_attribution(old.attribution, new.attribution)     # 높은 점수 우선, methods 합집합, 근거 키 보존
    merged.tags = _dedupe_list(list(old.tags) + list(new.tags))
    merged.markers = _dedupe_list(list(old.markers) + list(new.markers))
    merged.sensitive_hits = _dedupe_list(list(old.sensitive_hits) + list(new.sensitive_hits), MAX_SENSITIVE_HITS)
    seen_fp = {j.get("fp") for j in old.jwt}
    merged.jwt = (list(old.jwt) + [j for j in new.jwt if j.get("fp") not in seen_fp])[:MAX_JWT]
    merged.bypass_active = _dedupe_list(list(old.bypass_active) + list(new.bypass_active))
    if old.response is None and new.response is not None:
        merged.response = new.response
    if old.error is None and new.error is not None:
        merged.error = new.error
    if new.websocket is not None:
        ow = (old.websocket or {}) if recount else {}
        samples = list(ow.get("samples") or []) + list(new.websocket.get("samples") or [])
        merged.websocket = {"messages": max(int(ow.get("messages") or 0), int(new.websocket.get("messages") or 0)),
                            "from_client": new.websocket.get("from_client") if new.websocket.get("from_client") is not None else ow.get("from_client"),
                            "close_code": new.websocket.get("close_code") if new.websocket.get("close_code") is not None else ow.get("close_code"),
                            "samples": samples[-WEBSOCKET_SAMPLE_LIMIT:]}
        unread = int(ow.get("unread") or 0) + int(new.websocket.get("unread") or 0)
        if unread:                                # 표본에서 밀려난 바이너리·잘린 메시지도 남긴다 (flow.sensitive 의 내용 미확인 판정)
            merged.websocket["unread"] = unread
    for side in ("client", "server"):
        base = dict(getattr(old, side) or {})
        for key, value in (getattr(new, side) or {}).items():
            if base.get(key) in (None, "", []) and value not in (None, "", []):
                base[key] = value
        setattr(merged, side, base)
    if old.host_class == "unknown" and new.host_class != "unknown":
        merged.host_class = new.host_class
        merged.first_party_source = new.first_party_source
    if new.extra:
        extra = dict(old.extra or {})
        for key, value in new.extra.items():
            if isinstance(value, (int, float)) and isinstance(extra.get(key), (int, float)):
                extra[key] = max(extra[key], value)
            else:
                extra.setdefault(key, value)
        merged.extra = extra
    # 두 관측이 같은 마커 목록으로 대조됐을 때만 표시를 남긴다 (연결 도중 마커가 설정되면 앞부분은 대조된 적이 없음)
    if new.request is not None and (old.extra or {}).get("marker_set") != (new.extra or {}).get("marker_set"):
        merged.extra = {k: v for k, v in (merged.extra or {}).items() if k != "marker_set"}
    if old.ca_trust == "unknown" and new.ca_trust != "unknown":
        merged.ca_trust = new.ca_trust
    return merged


class FlowStore:
    """§6.2 저장소. 모든 공개 메서드는 동기이며 스레드 안전하다 (읽기 메서드는 사본을 돌려준다)."""

    def __init__(self, evidence_dir: str | os.PathLike[str] | None, *, max_flows: int = 5000, persist: bool = True,
                 bodies_max_mb: int = 1024, clock: Any = None, log: Callable[..., None] | None = None,
                 rotate_bytes: int = ROTATE_BYTES) -> None:
        self.evidence_dir = Path(evidence_dir) if evidence_dir else None
        self.max_flows = max(1, int(max_flows))
        self.persist = bool(persist) and self.evidence_dir is not None
        self.bodies_max_mb = int(bodies_max_mb)
        self.clock = clock or _SystemClock()
        self._log_fn = log
        self.rotate_bytes = int(rotate_bytes)
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._ring: deque[str] = deque()
        self._by_id: dict[str, Flow] = {}
        self._inventory: dict[str, dict[str, Any]] = {}
        self._sessions: list[CaptureSession] = []
        self._active_id: str | None = None
        self._imports: dict[str, dict[str, Any]] = {}
        self._pending: dict[str, Flow] = {}
        self._last_flush = self.clock.monotonic()
        self._sessions_dirty = False
        self._sessions_unsaved = False     # 마지막 저장이 실패했는지: 저장될 때까지 다시 시도한다 (save_due)
        self._imports_unsaved = False
        self._seen: str | None = None      # sessions.json 의 seen: 활성 세션을 연 서버가 켜져 있음을 확인한 마지막 시각
        self._seen_saved = self._last_flush
        self._sessions_loaded = False      # sessions.json 을 읽었는지 (_load_sessions): 읽기 전 저장은 디스크 세션을 보존해 합친다
        self._earlier: set[str] = set()    # 이전 서버 실행에서 시작했고 이번 실행에서 재개하지 않은 세션 id
        self._version = 0
        self._stats_cache: dict[Any, tuple[int, dict[str, Any]]] = {}
        self.evicted = 0
        self.deduped = 0
        self.invalid = 0
        self.import_count = 0
        self.appended = 0
        self.restored = 0
        self.unsessioned_received = 0

    # ------------------------------------------------------------------ 경로·로그
    @property
    def flows_dir(self) -> Path | None:
        return self.evidence_dir / EVIDENCE_SUBDIR if self.evidence_dir else None

    def _path(self, name: str) -> Path | None:
        d = self.flows_dir
        return d / name if d is not None else None

    def _log(self, msg: str, level: str = "info") -> None:
        if self._log_fn is not None:
            try:
                self._log_fn(msg, level)
            except Exception:  # noqa: BLE001 - 로그 실패는 저장소 동작에 영향 없음
                pass

    def _now(self) -> float:
        return float(self.clock.now())

    def _touch(self) -> None:
        self._version += 1
        self._stats_cache.clear()

    # ------------------------------------------------------------------ 적재
    def append(self, flow: Flow) -> bool:
        """새 플로우면 True, 같은 id 의 기존 플로우에 병합했으면 False."""
        return self.add(flow)[1] == "new"

    def add(self, flow: Flow, *, recount: bool = True) -> tuple[Flow, str]:
        """적재 → (저장된 플로우, new|assigned|merged). assigned 는 세션 없이 저장했던 기록이 이번에 세션에 들어간 경우.

        recount=False(이미 가져온 파일을 세션 지정으로 다시 읽음)면 세션 없는 기록만 세션에 넣고 나머지 기록은 건드리지 않는다."""
        with self._lock:
            old = self._by_id.get(flow.id)
            if old is not None:
                assigned = old.session is None and bool(flow.session)
                if not recount and not assigned:
                    return old, "merged"
                merged = merge_flows(old, flow, recount=recount)
                self._by_id[flow.id] = merged
                if recount and flow.update_kind != "websocket_message":
                    self.deduped += 1
                if assigned:
                    self._inventory_assign(old, merged)
                    self._count_in_session(merged)
                self._inventory_update(old, merged, added_count=merged.count - old.count)
                self._queue_write(merged)
                self._touch()
                return merged, "assigned" if assigned else "merged"
            stored = copy.copy(flow)
            stored.full_bodies = {}
            stored.update_kind = None
            if len(self._ring) >= self.max_flows:
                evicted_id = self._ring.popleft()
                self._by_id.pop(evicted_id, None)
                self.evicted += 1
            self._ring.append(stored.id)
            self._by_id[stored.id] = stored
            self.appended += 1
            if stored.session is None:
                self.unsessioned_received += 1
            self._inventory_add(stored)
            self._count_in_session(stored)
            self._queue_write(stored)
            self._touch()
            return stored, "new"

    def _count_in_session(self, flow: Flow) -> None:
        sess = self._session(flow.session) if flow.session else None
        if sess is not None:
            sess.flows += 1
            if flow.kind == "tls_failed":
                sess.tls_failures += 1
            self._sessions_dirty = True

    def extend(self, flows: Iterable[Flow]) -> tuple[int, int]:
        """여러 플로우 적재 → (신규, 병합)."""
        new = merged = 0
        for flow in flows:
            if self.append(flow):
                new += 1
            else:
                merged += 1
        return new, merged

    def note_invalid(self, n: int = 1) -> None:
        with self._lock:
            self.invalid += int(n)
            self._touch()

    def note_import(self) -> None:
        with self._lock:
            self.import_count += 1
            self._touch()

    # ------------------------------------------------------------------ 호스트 인벤토리
    def _inventory_entry(self, host: str, flow: Flow) -> dict[str, Any]:
        entry = self._inventory.get(host)
        if entry is None:
            entry = {"host": host, "class": flow.host_class, "total": _counters(), "by_session": {}}
            self._inventory[host] = entry
        if flow.host_class != "unknown" or entry["class"] == "unknown":
            entry["class"] = flow.host_class
        return entry

    @staticmethod
    def _bump(counters: dict[str, Any], flow: Flow, count: int, flags: dict[str, bool]) -> None:
        counters["count"] += count
        for key, on in flags.items():
            if on:
                counters[key] += 1
        ts = float(flow.ts or 0.0)
        counters["first_ts"] = ts if counters["first_ts"] is None else min(counters["first_ts"], ts)
        last = max(ts, float(flow.ts_end or 0.0)) if flow.ts_end else ts
        counters["last_ts"] = last if counters["last_ts"] is None else max(counters["last_ts"], last)

    def _inventory_add(self, flow: Flow) -> None:
        host = normalize_host(flow.host)
        if not host:
            return
        entry = self._inventory_entry(host, flow)
        flags = _flow_flags(flow)
        count = max(1, int(flow.count or 1))
        self._bump(entry["total"], flow, count, flags)
        per = entry["by_session"].setdefault(flow.session or "", _counters())
        self._bump(per, flow, count, flags)

    def _inventory_assign(self, old: Flow, merged: Flow) -> None:
        """세션에 들어간 기록의 몫(건수·표시)을 미세션 집계에서 그 세션의 집계로 옮긴다 (전체 집계는 그대로)."""
        entry = self._inventory.get(normalize_host(old.host))
        rest = entry["by_session"].get("") if entry is not None else None
        if rest is None:
            return
        count, flags = max(1, int(old.count or 1)), _flow_flags(old)
        rest["count"] = max(0, rest["count"] - count)
        for key, on in flags.items():
            if on:
                rest[key] = max(0, rest[key] - 1)
        if not rest["count"]:
            del entry["by_session"][""]
        self._bump(entry["by_session"].setdefault(merged.session or "", _counters()), old, count, flags)

    def _inventory_update(self, old: Flow, merged: Flow, added_count: int) -> None:
        host = normalize_host(merged.host)
        if not host:
            return
        entry = self._inventory_entry(host, merged)
        before, after = _flow_flags(old), _flow_flags(merged)
        flags = {k: (after[k] and not before[k]) for k in after}
        self._bump(entry["total"], merged, max(0, added_count), flags)
        per = entry["by_session"].setdefault(merged.session or "", _counters())
        self._bump(per, merged, max(0, added_count), flags)

    def hosts(self, session: Any = None) -> list[dict[str, Any]]:
        """호스트 인벤토리 행 {host, class, count, decrypted, tls_failed, cleartext, sensitive, first_ts, last_ts, sessions}."""
        keys = self._session_keys(session)
        rows: list[dict[str, Any]] = []
        with self._lock:
            for host, entry in self._inventory.items():
                if keys is None:
                    c = entry["total"]
                else:
                    c = _counters()
                    for key in keys:
                        part = entry["by_session"].get(key)
                        if part is None:
                            continue
                        for field_name in ("count", "decrypted", "tls_failed", "cleartext", "sensitive"):
                            c[field_name] += part[field_name]
                        for field_name, fn in (("first_ts", min), ("last_ts", max)):
                            if part[field_name] is not None:
                                c[field_name] = part[field_name] if c[field_name] is None else fn(c[field_name], part[field_name])
                    if not c["count"]:
                        continue
                rows.append({"host": host, "class": entry["class"], "count": c["count"], "decrypted": c["decrypted"],
                             "tls_failed": c["tls_failed"], "cleartext": c["cleartext"], "sensitive": c["sensitive"],
                             "first_ts": c["first_ts"], "last_ts": c["last_ts"],
                             "sessions": sorted(k for k in entry["by_session"] if k)})
        rows.sort(key=lambda r: (r["class"] not in FIRST_PARTY_CLASSES, -r["count"], r["host"]))
        return rows

    @staticmethod
    def _session_keys(session: Any) -> list[str] | None:
        if session is None:
            return None
        if session == "unsessioned":
            return [""]
        if isinstance(session, (list, tuple, set)):
            return [str(s) for s in session]
        return [str(session)]

    # ------------------------------------------------------------------ 조회
    @staticmethod
    def _in_session(flow: Flow, session: Any) -> bool:
        if session is None:
            return True
        if session == "unsessioned":
            return flow.session is None
        if isinstance(session, (list, tuple, set)):
            return flow.session in {str(s) for s in session}
        return flow.session == str(session)

    def get(self, flow_id: str) -> Flow | None:
        with self._lock:
            flow = self._by_id.get(str(flow_id))
            return copy_flow(flow) if flow is not None else None

    def __len__(self) -> int:
        with self._lock:
            return len(self._ring)

    def all_flows(self) -> list[Flow]:
        with self._lock:
            return [copy_flow(self._by_id[i]) for i in self._ring if i in self._by_id]

    def evidence_flows(self) -> list[Flow]:
        """귀속 근거 키(ATTRIBUTION_EVIDENCE_KEYS: socket_owner·wireguard·hook_match)가 하나라도 있는 플로우 사본 (링 순서)."""
        with self._lock:
            refs = [self._by_id[i] for i in self._ring
                    if i in self._by_id and any(self._by_id[i].attribution.get(k) for k in ATTRIBUTION_EVIDENCE_KEYS)]
        return [copy_flow(f) for f in refs]

    def snapshot_for(self, session: Any = None, min_score: float = 0.6, include_os_noise: bool = False,
                     hosts: Iterable[str] | None = None) -> list[Flow]:
        """플러그인용 사본 목록: 세션 선택자 + 귀속 점수 ≥ min_score + OS 잡음 제외(include_os_noise=False) + 호스트 패턴(선택)."""
        host_patterns = list(hosts) if hosts is not None else None
        refs: list[Flow] = []
        with self._lock:                      # 잠금 안에서는 참조만 모은다 (저장 플로우는 기록 시 복사라 원본이 바뀌지 않는다)
            for fid in self._ring:
                flow = self._by_id.get(fid)
                if flow is None or not self._in_session(flow, session):
                    continue
                if float(flow.attribution.get("score") or 0.0) < float(min_score):
                    continue
                if not include_os_noise and flow.host_class == "os_noise":
                    continue
                if host_patterns is not None and not match_host(flow.host, host_patterns):
                    continue
                refs.append(flow)
        refs.sort(key=lambda f: (f.ts, f.id))
        return [copy_flow(f) for f in refs]

    def query(self, *, session: Any = None, host: str | None = None, kind: str | None = None, scheme: str | None = None,
              status: Any = None, tag: str | None = None, attr_min: Any = None, since: Any = None, until: Any = None,
              q: str | None = None, limit: int = 200, offset: int = 0, order: str = "desc") -> tuple[int, list[Flow]]:
        """REST/CLI 목록 조회 → (총 건수, 플로우 사본). host 는 글롭, q 는 호스트·경로 부분 일치(대소문자 무시)."""
        since_ts, until_ts = _as_ts(since), _as_ts(until)
        for label, raw, parsed in (("since", since, since_ts), ("until", until, until_ts)):
            if raw not in (None, "") and parsed is None:               # 해석 불가 값은 조용히 무시하지 않고 400 으로 거부 (U6)
                raise FlowQueryError(QUERY_TIME_ERROR.format(key=label, value=str(raw)[:60]))
        status_v = int(status) if status not in (None, "") else None
        attr_v = float(attr_min) if attr_min not in (None, "") else None
        needle = str(q).lower() if q else None
        rows: list[Flow] = []
        with self._lock:
            for fid in self._ring:
                f = self._by_id.get(fid)
                if f is None or not self._in_session(f, session):
                    continue
                if host and not match_host(f.host, [host]):
                    continue
                if kind and f.kind != kind:
                    continue
                if scheme and str((f.request or {}).get("scheme") or "") != scheme:
                    continue
                if status_v is not None and (f.response or {}).get("status") != status_v:
                    continue
                if tag and tag not in f.tags:
                    continue
                if attr_v is not None and float(f.attribution.get("score") or 0.0) < attr_v:
                    continue
                if since_ts is not None and f.ts < since_ts:
                    continue
                if until_ts is not None and f.ts > until_ts:
                    continue
                if needle and needle not in f.host.lower() and needle not in str((f.request or {}).get("path") or "").lower():
                    continue
                rows.append(f)
        rows.sort(key=lambda f: (f.ts, f.id), reverse=(str(order).lower() != "asc"))
        total = len(rows)
        start = max(0, int(offset or 0))
        size = max(0, int(limit if limit is not None else 200))
        return total, [copy_flow(f) for f in rows[start:start + size]]

    def stats(self, session: Any = None) -> dict[str, Any]:
        """§6.2 stats() 모양 (+ hosts, tls_failed, sensitive, unsessioned). watch_dir/warning 은 서비스가 채운다."""
        key = json.dumps(sorted(session) if isinstance(session, (list, tuple, set)) else session, default=str)
        with self._lock:
            cached = self._stats_cache.get(key)
            if cached is not None and cached[0] == self._version:
                return copy.deepcopy(cached[1])
            flows = [f for f in (self._by_id.get(i) for i in self._ring) if f is not None and self._in_session(f, session)]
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
            active = self._session(self._active_id) if self._active_id else None
            out: dict[str, Any] = {
                "enabled": True, "flows": len(flows), "in_memory": len(self._ring), "sessions": len(self._sessions),
                "active_session": active.to_dict() if active is not None else None, "by_kind": by_kind, "by_class": by_class,
                "by_attribution": by_attr,
                "cleartext": sum(1 for f in flows if "cleartext" in f.tags or "ws_cleartext" in f.tags),
                "tls_legacy": sum(1 for f in flows if "tls_legacy" in f.tags),
                "handshake_failed_hosts": sorted({f.host for f in flows if f.kind == "tls_failed" and f.host}),
                "decrypted_first_party_hosts": sorted({f.host for f in flows if "decrypted" in f.tags and f.host_class in FIRST_PARTY_CLASSES}),
                "pii_flows": sum(1 for f in flows if "pii" in f.tags or f.markers),
                "token_in_url": sum(1 for f in flows if "token_in_url" in f.tags),
                "last_ts": max((max(f.ts, f.ts_end or 0.0) for f in flows), default=None),
                "sources": sources, "imports": self.import_count, "evicted": self.evicted, "deduped": self.deduped,
                "invalid": self.invalid, "watch_dir": None, "evidence_dir": EVIDENCE_SUBDIR,
                "hosts": len({normalize_host(f.host) for f in flows if f.host}), "tls_failed": by_kind.get("tls_failed", 0),
                "sensitive": sum(1 for f in flows if f.sensitive_hits or f.markers),
                "unsessioned": sum(1 for f in (self._by_id.get(i) for i in self._ring) if f is not None and f.session is None),
            }
            self._stats_cache[key] = (self._version, out)
            return copy.deepcopy(out)

    def unsessioned_count(self) -> int:
        with self._lock:
            return sum(1 for f in (self._by_id.get(i) for i in self._ring) if f is not None and f.session is None)

    # ------------------------------------------------------------------ 본문 파일
    def body_ref(self, sha: str) -> str:
        return PurePosixPath(EVIDENCE_SUBDIR, BODIES_DIR, sha[:2], f"{sha}.txt").as_posix()

    def write_body(self, text: str | None) -> str | None:
        """저장할 전체 본문을 flows/bodies/<k[:2]>/<k>.txt 로 기록 → 증적 상대 참조 (k = 기록할 본문의 UTF-8 SHA-256, 서버 계산).

        파일 이름이 실제 내용의 해시이므로 같은 이름의 기존 파일은 같은 내용이다 (재사용 안전). 수집 이벤트가 보낸 sha256(원본 본문 해시,
        Body.sha256)은 파일 이름에 쓰지 않는다: 수집 경로에 접근한 다른 송신자가 예측 가능한 본문 해시로 위조 본문을 미리 심을 수 없다.
        persist=False 이거나 본문이 없으면 None. 워커 스레드에서 호출해도 안전하다 (임시 파일 후 원자적 교체)."""
        if not self.persist or text is None:
            return None
        flows_dir = self.flows_dir
        assert flows_dir is not None
        data = str(text).encode("utf-8", "replace")
        key = hashlib.sha256(data).hexdigest()
        target = flows_dir / BODIES_DIR / key[:2] / f"{key}.txt"
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.{threading.get_ident()}.tmp")
            tmp.write_bytes(data)
            os.replace(tmp, target)
        return self.body_ref(key)

    def body(self, flow_id: str, which: str) -> str | None:
        """플로우의 request/response 저장 전체 본문 (파일이 없으면 미리보기, 본문이 없으면 None)."""
        flow = self.get(flow_id)
        if flow is None:
            return None
        message = flow.request if which == "request" else flow.response
        if not message:
            return None
        body = message.get("body") or {}
        ref = body.get("file")
        if ref and self.evidence_dir is not None:
            path = self.evidence_dir.joinpath(*PurePosixPath(str(ref)).parts)
            try:
                return path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
        if not body.get("present"):
            return None
        return str(body.get("preview") or "")

    def prune_bodies(self, max_mb: int | None = None) -> tuple[int, int]:
        """보관 중인 flows*.jsonl 세대와 메모리 플로우가 참조하지 않는 본문 파일을 지우고, 그래도 상한을 넘으면 오래된 파일부터 지운다.

        → (삭제 파일 수, 회수 바이트). 회수가 있으면 '트래픽 본문 저장소 정리: {n}개 {mb}MB 회수' 로그."""
        flows_dir = self.flows_dir
        if flows_dir is None:
            return 0, 0
        bodies_dir = flows_dir / BODIES_DIR
        if not bodies_dir.is_dir():
            return 0, 0
        cap = int(self.bodies_max_mb if max_mb is None else max_mb) * 1024 * 1024
        referenced: set[str] = set()
        for path in self._generation_paths():
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fo:
                    for line in fo:
                        if "flows/bodies/" in line:
                            referenced.update(BODY_REF_RX.findall(line))
            except OSError:
                continue
        with self._lock:
            for flow in list(self._by_id.values()) + list(self._pending.values()):
                for message in (flow.request, flow.response):
                    ref = ((message or {}).get("body") or {}).get("file")
                    if ref:
                        referenced.add(str(ref))
        files: list[tuple[float, int, Path, str]] = []
        for path in bodies_dir.glob("*/*.txt"):
            try:
                st = path.stat()
            except OSError:
                continue
            ref = PurePosixPath(EVIDENCE_SUBDIR, BODIES_DIR, path.parent.name, path.name).as_posix()
            files.append((st.st_mtime, st.st_size, path, ref))
        removed = 0
        freed = 0
        kept: list[tuple[float, int, Path, str]] = []
        for entry in files:
            if entry[3] not in referenced:
                try:
                    entry[2].unlink()
                    removed += 1
                    freed += entry[1]
                except OSError:
                    kept.append(entry)
            else:
                kept.append(entry)
        total = sum(e[1] for e in kept)
        if total > cap:
            for entry in sorted(kept, key=lambda e: e[0]):
                if total <= cap:
                    break
                try:
                    entry[2].unlink()
                except OSError:
                    continue
                removed += 1
                freed += entry[1]
                total -= entry[1]
        for sub in bodies_dir.iterdir():
            try:
                if sub.is_dir() and not any(sub.iterdir()):
                    sub.rmdir()
            except OSError:
                continue
        if removed:
            self._log(PRUNE_LOG.format(n=removed, mb=round(freed / (1024 * 1024), 1)))
        return removed, freed

    # ------------------------------------------------------------------ jsonl 영속화
    def _generation_paths(self) -> list[Path]:
        flows_dir = self.flows_dir
        if flows_dir is None:
            return []
        out = [flows_dir / FLOWS_FILE]
        out += [flows_dir / f"flows.{n}.jsonl" for n in range(1, KEEP_GENERATIONS + 1)]
        return [p for p in out if p.is_file()]

    def _queue_write(self, flow: Flow) -> None:
        if self.persist:
            self._pending.pop(flow.id, None)
            self._pending[flow.id] = flow

    def pending_writes(self) -> int:
        with self._lock:
            return len(self._pending)

    def flush_due(self) -> bool:
        with self._lock:
            if not self._pending:
                return False
            return len(self._pending) >= FLUSH_LINES or self.clock.monotonic() - self._last_flush >= FLUSH_INTERVAL_S

    def flush(self, force: bool = False) -> int:
        """대기 중인 플로우 줄을 flows.jsonl 에 추가 (0.5초 또는 100줄 단위, force 면 즉시) → 기록 줄 수. 회전 시 본문 정리."""
        if not self.persist:
            return 0
        with self._lock:
            if not self._pending:
                return 0
            if not force and not (len(self._pending) >= FLUSH_LINES or self.clock.monotonic() - self._last_flush >= FLUSH_INTERVAL_S):
                return 0
            batch = list(self._pending.values())
            self._pending.clear()
            self._last_flush = self.clock.monotonic()
        lines = [json.dumps(f.to_dict(), ensure_ascii=False, separators=(",", ":"), default=str) + "\n" for f in batch]
        data = "".join(lines).encode("utf-8", "replace")
        rotated = False
        with self._io_lock:
            path = self._path(FLOWS_FILE)
            assert path is not None
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                size = path.stat().st_size if path.is_file() else 0
                if size and size + len(data) > self.rotate_bytes:
                    self._rotate()
                    rotated = True
                with open(path, "ab+") as fo:
                    if fo.tell() == 0:
                        header = {"schema": FLOWS_SCHEMA, "created": iso(self._now())}
                        fo.write((json.dumps(header, ensure_ascii=False) + "\n").encode("utf-8"))
                    else:
                        fo.seek(-1, os.SEEK_END)
                        if fo.read(1) != b"\n":                 # 기록 도중 끊긴 줄 (강제 종료, 디스크 공간 부족) 뒤에 이어 붙이지 않는다
                            fo.write(b"\n")
                    fo.write(data)
            except OSError:                                    # 다음 flush 에서 다시 쓴다. 그사이 바뀐 플로우는 바뀐 내용으로 쓴다
                with self._lock:
                    self._pending = {**{f.id: self._by_id.get(f.id, f) for f in batch}, **self._pending}
                    for fid in list(self._pending)[:-self.max_flows]:
                        del self._pending[fid]
                raise
        if self._sessions_dirty:
            self._record_sessions()
        if rotated:
            self.prune_bodies()
        return len(lines)

    def _rotate(self) -> None:
        flows_dir = self.flows_dir
        assert flows_dir is not None
        oldest = flows_dir / f"flows.{KEEP_GENERATIONS}.jsonl"
        if oldest.exists():
            oldest.unlink()
        for n in range(KEEP_GENERATIONS - 1, 0, -1):
            src = flows_dir / f"flows.{n}.jsonl"
            if src.exists():
                os.replace(src, flows_dir / f"flows.{n + 1}.jsonl")
        current = flows_dir / FLOWS_FILE
        if current.exists():
            os.replace(current, flows_dir / "flows.1.jsonl")

    def rotate(self) -> bool:
        """현재 flows.jsonl 을 flows.1.jsonl 로 밀어낸다 (있을 때만, 5세대 보관) → 회전 여부. 시뮬레이션 시작 시 이전 기록 분리용."""
        path = self._path(FLOWS_FILE)
        if not self.persist or path is None or not path.is_file():
            return False
        with self._io_lock:
            self._rotate()
        return True

    def check_files(self) -> None:
        """저장된 기록을 모두 읽을 수 있는지 확인한다. 잠긴 파일은 잠시 기다리고, 끝내 읽지 못하면 StateFileError: 빈 목록으로 시작하면 다음 저장이 캡처
        세션을 지우고, 플로우 없이 점검하면 트래픽이 없던 것으로 판정한다. serve·start 가 서버를 띄우기 전에도 부른다."""
        for path in [p for p in map(self._path, (SESSIONS_FILE, IMPORTS_FILE)) if p is not None and p.is_file()] + self._generation_paths():
            try:
                savefile.retry_io(lambda: open(path, "rb").close())
            except FileNotFoundError:
                continue
            except OSError as e:
                raise savefile.refusal("트래픽 기록 파일을 읽지 못함", path, e) from e

    def reload(self, *, close_open: bool = True) -> int:
        """세션(sessions.json; 열린 세션은 server-stop 으로 닫음)·가져오기 기록(imports.json)·최신 플로우를 읽는다 → 복원 건수.

        close_open=False 는 서버 없이 저장소를 여는 오프라인 가져오기(xraygun flows import -p)용: 열린 세션을 닫지 않고 활성 세션 표식을
        그대로 두며 적재 단계에서 sessions.json 을 다시 쓰지 않는다 (서버 실행 중인 저장소의 활성 세션을 server-stop 으로 바꾸지 않게, D4).

        최신 세대부터, 각 세대는 파일 끝에서 앞으로 줄을 읽어 플로우 id 별 마지막 줄(병합 갱신 반영)을 고르고 서로 다른 id 가 max_flows 개가
        되면 멈춘다. 고정 줄 수 꼬리(max_flows×4)를 쓰지 않으므로 폴링 호스트·tls_ok 카운터의 병합 재기록 줄이 아무리 많아도 그 세대의
        오래된 서로 다른 플로우가 밀려나지 않는다 (D1). 이미 고른 id 의 더 오래된 줄은 id 만 보고 건너뛴다(JSON 해석 생략). 메모리는
        고른 플로우 max_flows 개로 제한된다. 해석할 수 없는 줄은 invalid 로 센다. 읽을 수 없는 파일이 있으면 StateFileError (check_files)."""
        self.check_files()
        self._load_sessions(close_open=close_open)
        self._load_imports()
        if self.flows_dir is None:
            return 0
        chosen: dict[str, Flow] = {}
        newest_first: list[str] = []
        invalid = 0
        for path in self._generation_paths():                # 최신 세대부터
            try:
                for line in _iter_lines_reversed(path):
                    quick = _quick_flow_id(line)
                    if quick is not None and quick in chosen:
                        continue
                    try:
                        record = json.loads(line)
                    except ValueError:
                        invalid += 1
                        continue
                    if not isinstance(record, dict) or "schema" in record:
                        continue
                    try:
                        flow = Flow.from_dict(record)
                    except (TypeError, ValueError):
                        invalid += 1
                        continue
                    if flow.id in chosen:
                        continue
                    chosen[flow.id] = flow
                    newest_first.append(flow.id)
                    if len(newest_first) >= self.max_flows:
                        break
            except OSError:
                continue
            if len(newest_first) >= self.max_flows:
                break
        with self._lock:
            added = 0
            for fid in reversed(newest_first):
                if fid in self._by_id:
                    continue
                flow = chosen[fid]
                self._ring.append(fid)
                self._by_id[fid] = flow
                self._inventory_add(flow)
                added += 1
            self.restored = added
            self.invalid += invalid
            self._touch()
        if self.restored:
            self._log(RESTORE_LOG.format(n=self.restored))
        return self.restored

    def save_due(self) -> bool:
        return self.flush_due() or self.seen_due() or self._imports_unsaved

    def save(self, *, force: bool = False) -> None:
        """저장할 때가 된 기록(force 면 모두)을 저장한다. 플로우를 저장하지 못했으면 가져온 파일로도 남기지 않으며(set_import_record), 캡처 세션은 그때도
        저장한다."""
        imports = force or self._imports_unsaved
        try:
            self.flush(force=imports)
            if imports:
                self.save_imports()
        finally:
            if force or self.seen_due():
                self.save_sessions()

    def close(self) -> None:
        self.save(force=True)

    # ------------------------------------------------------------------ 세션
    def _session(self, session_id: str | None) -> CaptureSession | None:
        if not session_id:
            return None
        for sess in self._sessions:
            if sess.id == session_id:
                return sess
        return None

    @staticmethod
    def _copy_session(sess: CaptureSession | None) -> CaptureSession | None:
        return CaptureSession.from_dict(sess.to_dict()) if sess is not None else None

    def get_session(self, session_id: str) -> CaptureSession | None:
        with self._lock:
            return self._copy_session(self._session(str(session_id)))

    def active_session(self) -> CaptureSession | None:
        with self._lock:
            return self._copy_session(self._session(self._active_id))

    def sessions(self) -> list[CaptureSession]:
        with self._lock:
            return [self._copy_session(s) for s in self._sessions]  # type: ignore[misc]

    def earlier_sessions(self) -> set[str]:
        """이전 서버 실행에서 시작했고 이번 실행에서 재개하지 않은 세션 id."""
        with self._lock:
            return set(self._earlier)

    def _close(self, sess: CaptureSession, reason: str) -> None:
        sess.ended = iso(self._now())
        sess.ended_reason = reason if reason in ENDED_REASONS else "operator"
        if self._active_id == sess.id:
            self._active_id = None

    @staticmethod
    def _apply_fields(sess: CaptureSession, fields: dict[str, Any]) -> None:
        """세션 필드 적용. CA 확인 기록(ca_hash·ca_fingerprint)은 확인한 신뢰 상태에만 유효하다: ca_trust 가 다른 값으로 바뀌면 이전 기록을 지우고
        (같은 요청에 새 기록이 있으면 그 값만 남는다), 확인하지 못한 상태(unknown)에는 기록을 두지 않는다."""
        before = sess.ca_trust
        given = {k for k in ("ca_hash", "ca_fingerprint") if fields.get(k) is not None}
        for key, value in fields.items():
            if value is None or key not in SESSION_UPDATE_FIELDS:
                continue
            if key == "ca_trust":
                trust = str(value).strip().lower()
                if trust not in CA_TRUST_VALUES:
                    raise SessionRequestError(f"ca_trust 는 {'|'.join(CA_TRUST_VALUES)} 중 하나 (현재 값: {value!r})")
                sess.ca_trust = trust
            elif key == "tweaks":
                values = [value] if isinstance(value, str) else list(value)
                sess.tweaks = _dedupe_list(str(t).strip() for t in values if str(t).strip())
            elif key == "bypass_active":
                sess.bypass_active = _dedupe_list(str(t) for t in (value or []))
            elif key == "tls_floor_lowered":
                sess.tls_floor_lowered = bool(value)
            elif key == "proxy_reachable":
                sess.proxy_reachable = bool(value)
            elif key == "skew_ms":
                try:
                    sess.skew_ms = int(value)
                except (TypeError, ValueError):
                    raise SessionRequestError(f"skew_ms 는 정수 밀리초 (현재 값: {value!r})") from None
            elif key == "transport":
                sess.proxy = dict(sess.proxy or {}, transport=str(value))
            elif key == "proxy":
                if isinstance(value, dict):
                    sess.proxy = dict(sess.proxy or {}, **{k: v for k, v in value.items() if v is not None})
            elif key == "notes":
                sess.notes = str(value)
            else:
                setattr(sess, key, str(value) if key not in ("device",) else value)
        for key in ("ca_hash", "ca_fingerprint"):
            if sess.ca_trust == "unknown" or (sess.ca_trust != before and key not in given):
                setattr(sess, key, None)

    def start_session(self, **fields: Any) -> CaptureSession:
        """새 캡처 세션 시작. 활성 세션이 auto 면 replaced 로 종료, 점검자 세션이면 409. id 를 주면 그 id(cap-…)를 쓴다.

        요청 검사(점검자 세션 충돌·id 형식·id 중복·필드 값)를 모두 마친 뒤에만 자동 세션을 닫는다: 거부된 요청이 활성 세션을 없애 이후
        실시간 플로우가 미세션으로 쌓이지 않게."""
        fields = dict(fields)
        with self._lock:
            active = self._session(self._active_id)
            if active is not None and not active.auto:
                raise SessionConflict(f"진행 중인 캡처 세션 {active.id} → 먼저 종료")
            sid = fields.pop("id", None)
            if sid:
                if not valid_session_id(sid):
                    raise SessionRequestError(f"캡처 세션 id 형식 오류: {sid} → cap-YYYYmmdd-HHMMSS")
                if self._session(sid) is not None:
                    raise SessionConflict(f"캡처 세션 id 중복: {sid} → xraygun flows session resume {sid}")
            else:
                sid = new_session_id(self._now(), (s.id for s in self._sessions))
            sess = CaptureSession(id=str(sid), name=str(fields.pop("name", "") or ""), started=iso(self._now()) or "",
                                  auto=bool(fields.pop("auto", False)))
            self._apply_fields(sess, fields)                 # 값 오류(SessionRequestError)는 여기서, 활성 세션을 닫기 전에
            if active is not None:
                self._close(active, "replaced")
            self._sessions.append(sess)
            self._active_id = sess.id
            self._touch()
            out = self._copy_session(sess)
        self._record_sessions()
        assert out is not None
        return out

    def stop_session(self, session_id: str | None = None, reason: str = "operator") -> CaptureSession:
        """활성(또는 지정) 세션 종료. 활성 세션이 없으면 409 '진행 중인 캡처 세션 없음 → …'."""
        with self._lock:
            sess = self._session(session_id) if session_id else self._session(self._active_id)
            if session_id and sess is None:
                raise SessionNotFound(f"알 수 없는 캡처 세션: {session_id}")
            if sess is None or sess.ended is not None:
                raise SessionConflict(NO_ACTIVE_SESSION)
            self._close(sess, reason)
            self._touch()
            out = self._copy_session(sess)
        self._record_sessions()
        assert out is not None
        return out

    def resume_session(self, session_id: str) -> CaptureSession:
        """종료된 세션을 다시 연다 (ended 비움, 활성화). 다른 점검자 세션이 활성이면 409, 자동 세션은 replaced 로 종료."""
        with self._lock:
            sess = self._session(str(session_id))
            if sess is None:
                raise SessionNotFound(f"알 수 없는 캡처 세션: {session_id}")
            active = self._session(self._active_id)
            if active is not None and active.id != sess.id:
                if not active.auto:
                    raise SessionConflict(f"진행 중인 캡처 세션 {active.id} → 먼저 종료")
                self._close(active, "replaced")
            sess.ended = None
            sess.ended_reason = None
            self._sessions.remove(sess)
            self._sessions.append(sess)                      # 목록은 마지막으로 연 순서 (carried_sessions)
            self._active_id = sess.id
            self._earlier.discard(sess.id)
            self._touch()
            out = self._copy_session(sess)
        self._record_sessions()
        assert out is not None
        return out

    def update_session(self, session_id: str | None = None, **fields: Any) -> CaptureSession:
        """세션 필드 갱신 (기본: 활성 세션). 활성 세션이 없으면 409, 알 수 없는 id 는 404."""
        with self._lock:
            sess = self._session(session_id) if session_id else self._session(self._active_id)
            if sess is None:
                if session_id:
                    raise SessionNotFound(f"알 수 없는 캡처 세션: {session_id}")
                raise SessionConflict(NO_ACTIVE_SESSION)
            self._apply_fields(sess, fields)
            self._touch()
            out = self._copy_session(sess)
        self._record_sessions()
        assert out is not None
        return out

    def mark(self, kind: str, label: str | None = None, ts: Any = None, session_id: str | None = None) -> CaptureSession:
        """활성(또는 지정) 세션에 consent|phase 마커 추가. ts 는 epoch 초 또는 ISO (기본 현재)."""
        kind = str(kind or "").strip().lower()
        if kind not in MARKER_KINDS:
            raise SessionRequestError(f"마커 종류는 {'|'.join(MARKER_KINDS)} 중 하나 (현재 값: {kind!r})")
        stamp = _as_ts(ts)
        if ts not in (None, "") and stamp is None:
            raise SessionRequestError(f"마커 시각 해석 실패: {ts!r} → ISO 8601 또는 epoch 초")
        with self._lock:
            sess = self._session(session_id) if session_id else self._session(self._active_id)
            if sess is None:
                if session_id:
                    raise SessionNotFound(f"알 수 없는 캡처 세션: {session_id}")
                raise SessionConflict(NO_ACTIVE_SESSION)
            sess.markers.append({"kind": kind, "label": str(label) if label else None, "ts": iso(stamp if stamp is not None else self._now())})
            self._touch()
            out = self._copy_session(sess)
        self._record_sessions()
        assert out is not None
        return out

    def session_window(self, session_id: str) -> tuple[float | None, float | None]:
        with self._lock:
            sess = self._session(session_id)
            if sess is None:
                return None, None
            return parse_iso(sess.started), parse_iso(sess.ended) if sess.ended else None

    def session_for_ts(self, ts: float) -> str | None:
        """ts 를 창(started ≤ ts ≤ ended|지금)에 포함하는 가장 최근 세션 id."""
        best: tuple[float, str] | None = None
        with self._lock:
            for sess in self._sessions:
                start = parse_iso(sess.started)
                end = parse_iso(sess.ended) if sess.ended else self._now()
                if start is None or end is None or not (start - 1.0 <= ts <= end + 1.0):
                    continue
                if best is None or start > best[0]:
                    best = (start, sess.id)
        return best[1] if best else None

    def select_session(self, policy: str = "current", *, ca_trust: str | None = None, tls_floor_lowered: bool | None = None,
                       exclude_tweaks: Iterable[str] = (), usable: Callable[[CaptureSession], bool] | None = None) -> CaptureSession | None:
        """§6.2 세션 선택: ca_trust/tls_floor_lowered 지정 시 필드가 일치하고 tweaks 가 exclude_tweaks 와 겹치지 않는 가장 최근 세션
        (활성·종료 무관), 아니면 current = 활성 세션 또는 가장 최근 종료 세션, latest = 가장 최근 종료 세션, 'cap-…' = 그 세션,
        all/unsessioned = None. usable 이 거짓인 종료 세션은 고르지 않는다 (id 로 지정한 세션과 활성 세션은 그대로 쓴다)."""
        excluded = {str(t).lower() for t in exclude_tweaks or ()}

        def clean(s: CaptureSession) -> bool:
            return not ({str(t).lower() for t in s.tweaks} & excluded) and (usable is None or s.id == self._active_id or usable(s))

        def started(s: CaptureSession) -> float:
            return parse_iso(s.started) or 0.0

        def ended(s: CaptureSession) -> float:
            return parse_iso(s.ended) or 0.0

        with self._lock:
            if ca_trust is not None or tls_floor_lowered is not None:
                candidates = [s for s in self._sessions
                              if (ca_trust is None or s.ca_trust == ca_trust)
                              and (tls_floor_lowered is None or bool(s.tls_floor_lowered) == bool(tls_floor_lowered)) and clean(s)]
                if not candidates:
                    return None
                return self._copy_session(max(candidates, key=lambda s: (started(s), s.ended is None)))
            policy = str(policy or "current")
            if policy in ("all", "unsessioned"):
                return None
            closed = [s for s in self._sessions if s.ended is not None and clean(s)]
            latest_ended = max(closed, key=lambda s: (ended(s), started(s))) if closed else None
            if policy == "latest":
                return self._copy_session(latest_ended)
            if policy == "current":
                active = self._session(self._active_id)
                if active is not None and clean(active):
                    return self._copy_session(active)
                return self._copy_session(latest_ended)
            return self._copy_session(self._session(policy))

    def upgrade_attribution(self, flow_id: str, attribution: dict[str, Any]) -> Flow | None:
        """귀속 상향 (늦게 도착한 소켓 소유자·후킹 접속 근거): merge_attribution 결과가 기존과 다를 때만 기록 시 복사로 바꾸고 jsonl 에
        다시 기록한다 (재시작 뒤에도 상향 귀속 유지, reload 는 id 별 마지막 줄). 수준은 낮아지지 않는다 → 갱신 사본 또는 None."""
        with self._lock:
            flow = self._by_id.get(flow_id)
            if flow is None:
                return None
            merged = merge_attribution(flow.attribution, attribution)
            if merged == flow.attribution:
                return None
            updated = copy.copy(flow)
            updated.attribution = merged
            self._by_id[flow_id] = updated
            self._queue_write(updated)
            self._touch()
            return copy_flow(updated)

    def retag_consent(self, session_id: str, consent_ts: float, classes: Iterable[str] = ("third_party_sdk", "tracker")) -> list[str]:
        """동의 마커 이전(ts < consent_ts) 분석·광고 호스트 플로우에 consent_before 태그 → 태그를 새로 붙인 플로우 id."""
        wanted = set(classes)
        changed: list[str] = []
        with self._lock:
            for fid in self._ring:
                flow = self._by_id.get(fid)
                if flow is None or flow.session != session_id or flow.host_class not in wanted or flow.ts >= consent_ts:
                    continue
                if "consent_before" in flow.tags:
                    continue
                updated = copy.copy(flow)
                updated.tags = list(flow.tags) + ["consent_before"]
                self._by_id[fid] = updated
                self._queue_write(updated)
                changed.append(fid)
            if changed:
                self._touch()
        return changed

    def flag_before_ca_check(self, session_id: str) -> list[str]:
        """지금까지 수락한 세션의 핸드셰이크 실패에 extra.before_ca_check 표시 → 새로 표시한 플로우 id. CA 확인 기록보다 먼저 온 실패의 시점에는
        기기에 CA 가 있었는지 확인된 적이 없으므로, flow.pinning 은 그 실패를 사용자 CA 상태의 근거로 세지 않는다."""
        changed: list[str] = []
        with self._lock:
            for fid in self._ring:
                flow = self._by_id.get(fid)
                if flow is None or flow.session != session_id or flow.kind != "tls_failed" or (flow.extra or {}).get("before_ca_check"):
                    continue
                updated = copy.copy(flow)
                updated.extra = dict(flow.extra or {}, before_ca_check=True)
                self._by_id[fid] = updated
                self._queue_write(updated)
                changed.append(fid)
            if changed:
                self._touch()
        return changed

    def flow_trust_counts(self, session_id: str) -> dict[str, int]:
        """세션 플로우의 수락 시 ca_trust 별 건수 ({system|user|none|unknown: n})."""
        counts: dict[str, int] = {}
        with self._lock:
            for fid in self._ring:
                flow = self._by_id.get(fid)
                if flow is None or flow.session != session_id:
                    continue
                key = str(flow.ca_trust or "unknown")
                counts[key] = counts.get(key, 0) + 1
        return counts

    def retag_ca_trust(self, session_id: str, trust: str, *, only_unknown: bool = False) -> list[str]:
        """세션 플로우의 ca_trust 를 trust 로 재지정 (only_unknown 이면 미확인(unknown) 으로 수락된 플로우만) → 바뀐 플로우 id (기록 시 복사,
        jsonl 재기록). 세션 갱신(flows session update --ca-trust)의 소급 적용 경로 (D2)."""
        trust = str(trust or "").strip().lower()
        if trust not in CA_TRUST_VALUES:
            raise SessionRequestError(f"ca_trust 는 {'|'.join(CA_TRUST_VALUES)} 중 하나 (현재 값: {trust!r})")
        changed: list[str] = []
        with self._lock:
            for fid in self._ring:
                flow = self._by_id.get(fid)
                if flow is None or flow.session != session_id:
                    continue
                current = str(flow.ca_trust or "unknown")
                if current == trust or (only_unknown and current != "unknown"):
                    continue
                updated = copy.copy(flow)
                updated.ca_trust = trust
                self._by_id[fid] = updated
                self._queue_write(updated)
                changed.append(fid)
            if changed:
                self._touch()
        return changed

    def save_sessions(self) -> None:
        """sessions.json 저장. 디스크 목록을 아직 읽지 않은 저장소(reload 전: run() 보다 먼저 불린 stop()·수집)는 메모리에 없는 디스크 세션과
        디스크의 활성 표식을 보존해 합친 뒤 쓴다 (이전: 빈 메모리 목록으로 덮어써 캡처 세션 기록·ca_trust 단계가 사라짐). 쓰지 못하면 OSError 이며
        다음 주기에 다시 저장한다."""
        path = self._path(SESSIONS_FILE)
        if path is None or not self.persist:
            return
        with self._lock:
            sessions = [s.to_dict() for s in self._sessions]
            active = self._active_id
            loaded = self._sessions_loaded
            self._sessions_dirty = False
            if self._observing():
                self._seen, self._seen_saved = iso(self._now()), self.clock.monotonic()
            seen = self._seen
        try:
            if not loaded:
                disk = self._read_doc(path)
                mine = {d.get("id") for d in sessions}
                sessions = [d for d in _dict_rows(disk.get("sessions")) if d.get("id") not in mine] + sessions
                if active is None:
                    active, seen = (disk[k] if isinstance(disk.get(k), str) else None for k in ("active", "seen"))
            _atomic_write_json(path, {"schema": SESSIONS_SCHEMA, "active": active, "seen": seen, "sessions": sessions})
        except OSError:
            self._sessions_unsaved = True
            raise
        self._sessions_unsaved = False

    def _record_sessions(self) -> None:
        """세션 명령(시작·종료·갱신·재개·마커) 뒤의 저장. 명령은 이미 적용됐으므로 저장하지 못해도 실패로 돌려주지 않는다: 다음 주기에 다시 저장하고
        그때도 쓰지 못하면 FlowService._flush_store 가 알린다."""
        with contextlib.suppress(OSError):
            self.save_sessions()

    def _observing(self) -> bool:
        """활성 세션을 이 서버 실행이 열었는지. 오프라인 가져오기(close_open=False)가 읽은 다른 실행의 열린 세션은 관측하고 있는 것이 아니다."""
        return self._active_id is not None and self._active_id not in self._earlier

    def seen_due(self) -> bool:
        """세션 목록을 다시 저장할 때인지: 활성 세션의 마지막 확인 시각(강제 종료 뒤 세션의 종료 시각이 된다)이 오래됐거나 앞선 저장이 실패했다."""
        with self._lock:
            return self.persist and (self._sessions_unsaved or (self._observing() and self.clock.monotonic() - self._seen_saved >= SEEN_INTERVAL_S))

    def _read_doc(self, path: Path) -> dict[str, Any]:
        """저장소의 JSON 파일 (없으면 빈 사전). 손상된 파일은 사본을 남기고 빈 사전으로 본다. 읽지 못하거나 사본을 남기지 못하면 OSError: 부르는 쪽이 그
        파일을 덮어쓰지 않는다."""
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            return {}
        try:
            doc = json.loads(raw)
        except (ValueError, RecursionError):
            doc = None
        if isinstance(doc, dict):
            return doc
        self._log(f"트래픽 기록 파일 해석 실패: {path} → 이 파일의 기록 없이 계속 (손상된 원본의 사본: {savefile.keep_copy(path, raw)})", "warn")
        return {}

    def _load_sessions(self, *, close_open: bool = True) -> None:
        """sessions.json 적재. close_open(서버 시작)이면 열린 세션을 마지막 확인 시각(없는 형식이면 파일을 쓴 시각)에 server-stop 으로 닫고
        저장하며, 아니면(오프라인 가져오기) 열린 세션과 활성 세션 표식을 그대로 두고 파일을 다시 쓰지 않는다."""
        path = self._path(SESSIONS_FILE)
        if path is None or not path.is_file():
            self._sessions_loaded = True
            return
        written = min(path.stat().st_mtime, self._now())
        doc = self._read_doc(path)
        sessions: list[CaptureSession] = []
        for raw in _dict_rows(doc.get("sessions")):
            try:
                sessions.append(CaptureSession.from_dict(raw))
            except (TypeError, ValueError):
                continue
        active, seen = doc.get("active"), doc.get("seen")
        closed = []
        with self._lock:
            known = {s.id for s in self._sessions}
            sessions = [s for s in sessions if s.id not in known]
            for sess in sessions:
                if sess.ended is None:
                    if close_open:
                        sess.ended = iso(max(parse_iso(sess.started) or 0.0, parse_iso(seen) or written))
                        sess.ended_reason = "server-stop"
                        closed.append(sess.id)
                    elif sess.id == active and self._active_id is None:
                        self._active_id = sess.id
                self._earlier.add(sess.id)
            self._sessions[:0] = sessions                    # 적재 전에 연 세션보다 앞선다
            self._seen = self._seen or seen
            self._sessions_loaded = True
            self._touch()
        if closed:
            self._log(f"이전 실행에서 열린 캡처 세션 종료 처리: {', '.join(closed)} (server-stop)")
        if close_open:
            self._record_sessions()

    # ------------------------------------------------------------------ 가져오기 기록
    def import_record(self, path: str) -> dict[str, Any] | None:
        with self._lock:
            record = self._imports.get(str(path))
            return dict(record) if record is not None else None

    def import_records(self) -> list[dict[str, Any]]:
        """가져오기 기록 목록 (imports.json 의 파일별 기록에 file 키를 더한 사전, 시각순). 리포트의 가져오기 줄이 쓴다."""
        with self._lock:
            rows = [dict(record, file=path) for path, record in self._imports.items() if isinstance(record, dict)]
        rows.sort(key=lambda r: str(r.get("ts") or ""))
        return rows

    def set_import_record(self, path: str, record: dict[str, Any]) -> None:
        """가져온 파일을 기록한다. 플로우를 먼저 저장한다: 플로우 없이 이 기록만 남으면 같은 파일을 다시 가져올 수 없다. 저장하지 못하면 메모리에 두고
        다음 저장 때 쓴다."""
        with self._lock:
            self._imports[str(path)] = dict(record)
            self._imports_unsaved = self.persist and self.flows_dir is not None
        with contextlib.suppress(OSError):
            self.flush(force=True)
            self.save_imports()

    def save_imports(self) -> None:
        """imports.json 저장. 디스크의 기록과 합친 뒤 쓴다: 메모리에 없는 파일의 기록과 더 늦은 시각(ts)의 기록은 디스크 쪽을 유지하므로
        같은 저장소에 다른 프로세스(오프라인 가져오기 등)가 남긴 기록을 덮어써 지우지 않는다 (D4, 재가져오기·중복 계수 방지)."""
        path = self._path(IMPORTS_FILE)
        if path is None or not self.persist:
            return
        disk = _import_files(self._read_doc(path))
        with self._lock:
            for key, record in disk.items():
                mine = self._imports.get(key)
                if mine is None or (parse_iso(record.get("ts")) or 0.0) > (parse_iso(mine.get("ts")) or 0.0):
                    self._imports[key] = record
            doc = {"schema": IMPORTS_SCHEMA, "files": dict(self._imports)}
            self._imports_unsaved = False
        try:
            _atomic_write_json(path, doc)
        except OSError:
            self._imports_unsaved = True
            raise

    def _load_imports(self) -> None:
        path = self._path(IMPORTS_FILE)
        if path is None:
            return
        files = _import_files(self._read_doc(path))
        with self._lock:
            for key, value in files.items():
                self._imports.setdefault(key, value)


def _iter_lines_reversed(path: Path, chunk: int = 1 << 16) -> Iterator[str]:
    """파일의 줄을 끝에서 앞으로 (chunk 바이트 단위로 읽어 분할, UTF-8 대체 디코딩). 빈 줄은 건너뛴다. 메모리는 chunk + 가장 긴 줄."""
    with open(path, "rb") as fo:
        fo.seek(0, os.SEEK_END)
        pos = fo.tell()
        tail = b""
        while pos > 0:
            size = min(chunk, pos)
            pos -= size
            fo.seek(pos)
            data = fo.read(size) + tail
            pieces = data.split(b"\n")
            tail = pieces[0]
            for raw in reversed(pieces[1:]):
                if raw.strip():
                    yield raw.decode("utf-8", "replace")
        if tail.strip():
            yield tail.decode("utf-8", "replace")


def _quick_flow_id(line: str) -> str | None:
    """레코드 줄 머리의 "id" 값 (Flow.to_dict 는 id 를 첫 키로 쓴다). 모양이 다르면 None → 전체 해석."""
    m = _LINE_ID_RX.match(line)
    return m.group(1) if m else None


def _dict_rows(value: Any) -> list[dict[str, Any]]:
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _import_files(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """imports.json 의 파일별 기록."""
    files = doc.get("files")
    return {str(key): value for key, value in files.items() if isinstance(value, dict)} if isinstance(files, dict) else {}


def _atomic_write_json(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    os.replace(tmp, path)


__all__ = ["FlowStore", "merge_flows", "ROTATE_BYTES", "KEEP_GENERATIONS", "FLUSH_INTERVAL_S", "FLUSH_LINES", "IMPORTS_SCHEMA",
           "SESSIONS_FILE", "IMPORTS_FILE", "BODY_REF_RX", "FIRST_PARTY_CLASSES", "NO_ACTIVE_SESSION", "QUERY_TIME_ERROR", "copy_flow"]
