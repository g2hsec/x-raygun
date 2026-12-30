"""서버나 엔진에서 받은 자료와 이벤트 반영. Textual 을 쓰지 않으므로 이벤트만 넣어 시험할 수 있다.

apply(event) 는 바뀐 것의 이름을 집합으로 돌려주고, 셸이 그 집합을 각 탭의 update() 로 전한다.

    snapshot      모두 새로 받음 (접속, 재접속). 아래 이름도 함께 들어 있다
    items         항목의 판정, 결과, 실행 상태, 합계(summary)
    device        기기 연결, 점검 환경, 앱 파일
    hooks         후킹 상태와 스크립트 목록
    hook_events   새 후킹 이벤트 (hook_events 의 끝에 쌓임)
    flows         새 플로우 (flow_rows 의 끝에 쌓임), 통계(traffic)
    stores        저장소를 다시 읽음. overview 는 셸이 뒤이어 가져오고, 그때 한 번 더 알린다
    dumps         덤프 진행과 지난 덤프
    logs          실행 기록
"""
from __future__ import annotations

import time
from collections import deque
from typing import Any, Iterable

from .. import findings
from ..models import now_iso
from . import lines
from .widgets import clean

LOCAL_NOTICE_LIMIT = 20       # 다시 받은 스냅샷에 합쳐 보일 자체 기록(연결 끊김, 요청 실패) 수
HOOK_EVENTS_KEEP = 2000
FLOWS_KEEP = LOGS_KEEP = 500
DEVICE_DETAIL_LIMIT = 60      # 머리줄에 적는 기기 미연결 사유의 길이
EVERYTHING = frozenset({"snapshot", "items", "device", "hooks", "hook_events", "flows", "stores", "dumps", "logs"})


def _dict(x: Any) -> dict[str, Any] | None:
    return x if isinstance(x, dict) else None


class State:
    """화면이 읽는 자료. 값은 서버가 준 사전 그대로이고 여기서 고치지 않는다."""

    def __init__(self) -> None:
        self.snap: dict[str, Any] = {}
        self.items: dict[str, dict[str, Any]] = {}                       # 체크리스트 순서
        self.summary: dict[str, Any] = {}
        self.standards: dict[str, dict[str, Any]] = {}
        self.device: dict[str, Any] | None = None
        self.environment: dict[str, Any] | None = None
        self.artifact: dict[str, Any] | None = None
        self.hooks: dict[str, Any] | None = None                         # None: 서비스를 켜지 않았거나 옛 서버
        self.traffic: dict[str, Any] | None = None
        self.stores: dict[str, Any] | None = None                        # 읽기 상태 {state, rev, watch, exposed, read_at, error}
        self.dumps: dict[str, Any] | None = None
        self.overview: dict[str, Any] | None = None                      # GET /api/stores 의 답 (stores, manual). 셸이 채운다
        self.overview_error = ""
        self.hook_events: deque[dict[str, Any]] = deque(maxlen=HOOK_EVENTS_KEEP)   # 오래된 것부터
        self.flow_rows: deque[dict[str, Any]] = deque(maxlen=FLOWS_KEEP)
        self.notices: list[tuple[str, str]] = []                         # (글, 수준). 셸이 화면에 띄우고 비운다
        self._logs: deque[dict[str, Any]] = deque(maxlen=LOGS_KEEP)
        self._local: deque[dict[str, Any]] = deque(maxlen=LOCAL_NOTICE_LIMIT)
        self._received: dict[str, float] = {}
        self._hook_session, self._hook_past = "", set[str]()
        self._texts: dict[str, tuple[Any, str]] = {}

    # ------------------------------------------------------------ 이벤트
    def apply(self, event: dict[str, Any]) -> set[str]:
        fn = {"snapshot": self._snapshot, "item": self._item, "log": self._log, "device": self._device, "hook": self._hook, "hook_events": self._hook_events,
              "flows": self._flows, "stores": self._stores, "dump": self._dump}.get(str(event.get("type")))
        return fn(event) if fn else set()

    def _snapshot(self, e: dict[str, Any]) -> set[str]:
        self.snap = e
        self.standards, self.summary = _dict(e.get("standards")) or {}, _dict(e.get("summary")) or {}
        for name in ("device", "environment", "artifact", "hooks", "traffic", "stores", "dumps"):
            setattr(self, name, _dict(e.get(name)))
        self._session(self.hooks)
        now = time.monotonic()
        self.items = {str(p["id"]): p for p in e.get("items") or [] if isinstance(p, dict) and p.get("id")}
        self._received = dict.fromkeys(self.items, now)
        self._logs = deque((x for x in e.get("logs") or [] if isinstance(x, dict)), maxlen=LOGS_KEEP)
        return set(EVERYTHING)

    def _item(self, e: dict[str, Any]) -> set[str]:
        out = self.put(_dict(e.get("item")) or {})
        summary = _dict(e.get("summary"))
        if out and summary:
            self.summary = summary
            device = _dict(summary.get("device"))
            if device and device != self.device:                         # 항목 이벤트의 합계에 실린 기기 상태도 따라간다
                self.device = device
                out.add("device")
        return out

    def put(self, payload: dict[str, Any]) -> set[str]:
        """항목 하나를 바꾼다 (이벤트, 판정 요청의 답). 처음 보는 항목은 끝에 놓인다."""
        iid = str(payload.get("id") or "")
        if not iid:
            return set()
        self.items[iid] = payload
        self._received[iid] = time.monotonic()
        return {"items"}

    def _log(self, e: dict[str, Any]) -> set[str]:
        if _dict(e.get("log")):
            self._logs.append(e["log"])
        return {"logs"}

    def _device(self, e: dict[str, Any]) -> set[str]:
        self.device = _dict(e.get("device")) or self.device
        self.environment = _dict(e.get("environment")) or self.environment
        return {"device"}

    def _hook(self, e: dict[str, Any]) -> set[str]:
        hook = _dict(e.get("hook"))
        if hook is None:
            return set()
        before, self.hooks = (self.hooks or {}).get("state"), hook
        state = hook.get("state")
        if state != before:
            level = "error" if state == "error" else "warn" if state == "detached" else "info"
            self.notices.append((f"후킹 세션 {lines.hook_state(hook)}: {hook.get('detail') or hook.get('message') or '-'}", level))
        return {"hooks"} | self._session(hook)

    def _session(self, hook: dict[str, Any] | None) -> set[str]:
        """새 후킹 세션이면 지난 세션의 이벤트를 비운다. 서버도 다시 시작할 때 비우고, 지난 세션의 호출은 증적 파일에 남는다. 연결하는 동안은 세션 번호가 비어 온다."""
        new, gone = str((hook or {}).get("session_id") or ""), self._hook_session
        self._hook_session = new or gone
        if not new or not gone or new == gone:
            return set()
        self._hook_past.add(gone)
        self.hook_events = deque((x for x in self.hook_events if not self._past(x)), maxlen=HOOK_EVENTS_KEEP)
        return {"hook_events"}

    def _past(self, x: dict[str, Any]) -> bool:
        """지난 세션의 이벤트인지. 묶어 보내던 것이 새 세션 뒤에 오기도 한다. 사용자가 불러온 지난 세션(restored)은 그대로 둔다."""
        return str(x.get("session") or "") in self._hook_past and not x.get("restored")

    def _hook_events(self, e: dict[str, Any]) -> set[str]:
        return self.add_hook_events(e.get("events"))

    def add_hook_events(self, events: Any) -> set[str]:
        fresh = [x for x in events if isinstance(x, dict) and not self._past(x)] if isinstance(events, list) else []
        self.hook_events.extend(fresh)
        return {"hook_events"} if fresh else set()

    def _flows(self, e: dict[str, Any]) -> set[str]:
        stats = _dict(e.get("stats"))
        if stats:
            old = dict(self.traffic or {})
            if "active_session" in stats:                                # 처음 받은 CA 표기는 새 세션과 맞지 않을 수 있음
                old = {k: v for k, v in old.items() if k not in ("ca_trust", "ca_trust_ko")}
            self.traffic = {**old, **stats}
        return self.add_flows(e.get("added")) | {"flows"}

    def add_flows(self, rows: Any) -> set[str]:
        fresh = [x for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []
        self.flow_rows.extend(fresh)
        return {"flows"} if fresh else set()

    def seed_flows(self, rows: Any) -> set[str]:
        """접속 전에 쌓인 요청(최근 것부터 옴). 답을 기다리는 동안 이벤트로 먼저 온 번호는 빼고 앞에 놓아 시각순을 지킨다."""
        have = {x.get("id") for x in self.flow_rows}
        past = [x for x in reversed(rows) if isinstance(x, dict) and x.get("id") not in have] if isinstance(rows, list) else []
        self.flow_rows = deque([*past, *self.flow_rows], maxlen=FLOWS_KEEP)
        return {"flows"} if past else set()

    def _stores(self, e: dict[str, Any]) -> set[str]:
        self.stores = {**(self.stores or {}), **{k: v for k, v in e.items() if k not in ("type", "ts", "seq")}}
        return {"stores"}

    def _dump(self, e: dict[str, Any]) -> set[str]:
        self.dumps = _dict(e.get("dump")) or self.dumps
        return {"dumps"}

    # ------------------------------------------------------------ 실행 기록
    def note(self, msg: str, level: str = "info") -> None:
        """이 화면의 기록(연결 끊김, 요청 결과). 스냅샷을 다시 받아도 최근 것은 남는다."""
        self._local.append({"ts": now_iso(), "level": level, "msg": msg, "item": None})

    @property
    def local_notices(self) -> list[dict[str, Any]]:
        return list(self._local)

    def logs(self) -> list[dict[str, Any]]:
        """서버 로그와 자체 기록을 시각순으로. 같은 시각이면 서버 기록이 먼저다."""
        return sorted([*self._logs, *self._local], key=lambda x: lines.ts_sort_key(x.get("ts")))

    # ------------------------------------------------------------ 대상과 기기
    @property
    def target(self) -> dict[str, Any]:
        return _dict(self.snap.get("target")) or {}

    @property
    def platform(self) -> str:
        return str(self.target.get("platform") or "android")

    @property
    def package(self) -> str:
        return str(self.target.get("package") or "")

    @property
    def simulated(self) -> bool:
        return str(self.target.get("device") or "") == "demo" or "시뮬레이션" in str(self.snap.get("backend") or "")

    def device_text(self, short: bool = False) -> tuple[str, bool]:
        """기기 표시와 연결 여부. 연결이 끊긴 사실은 시뮬레이션 표시보다 먼저 보인다. 옛 서버처럼 기기 상태가 없으면 ('', True)."""
        d = self.device
        if d is None:
            return "", True
        if d.get("connected", True):
            model = lines.environment_line(self.environment).split(",")[0]
            text = "시뮬레이션" if self.simulated else "기기 연결됨"
            return (text if short or not model or self.simulated else f"{text}, {model}"), True
        detail = lines.clip(d.get("detail"), DEVICE_DETAIL_LIMIT)
        return ("기기 미연결" if short or not detail else f"기기 미연결 ({detail})"), False

    # ------------------------------------------------------------ 항목
    @staticmethod
    def of(item: dict[str, Any]) -> dict[str, Any]:
        return _dict(item.get("state")) or {}

    def status(self, item: dict[str, Any]) -> str:
        return str(self.of(item).get("status") or "pending")

    def phase(self, item: dict[str, Any]) -> str:
        """화면에 보일 상태: 점검중, 실행 차례 대기, 기기 대기가 판정보다 먼저다."""
        status = self.status(item)
        return "running" if item.get("running") or status == "running" else "queued" if item.get("queued") else "device_wait" if item.get("device_wait") else status

    def locked(self, item: dict[str, Any]) -> bool:
        return bool(self.of(item).get("locked"))

    def quiet(self, item: dict[str, Any]) -> bool:
        """확인필요 가운데 의심 근거가 나오지 않아 직접 확인만 남은 항목. suspect 를 싣지 않는 옛 서버의 항목은 근거가 있는 쪽으로 둔다."""
        return self.status(item) == "review" and item.get("suspect") is False

    @staticmethod
    def listed(item: dict[str, Any]) -> bool:
        """결과가 아니라 수동 점검표에 있는 항목. lane 을 싣지 않는 옛 서버의 항목은 결과로 둔다."""
        return item.get("lane") == findings.MANUAL

    def inside(self, item: dict[str, Any], kind: str) -> bool:
        """항목이 그 목록에 있는지. kind 는 판정(수동 점검표의 항목은 빠진다), manual(수동 점검표), all."""
        if kind == "all":
            return True
        return self.listed(item) if kind == findings.MANUAL else not self.listed(item) and self.status(item) == kind

    def done(self, item: dict[str, Any]) -> bool:
        """점검표에서 확인을 마친 항목 (양호나 해당없음). 취약으로 정하면 결과로 옮겨진다."""
        return self.status(item) in ("pass", "na")

    def count(self, kind: str) -> int:
        """그 목록의 항목 수. 판정의 수와 수동 점검표의 수를 더하면 전체 항목 수다."""
        return sum(self.inside(i, kind) for i in self.items.values())

    def left(self, items: Iterable[dict[str, Any]] | None = None) -> int:
        """수동 점검표에서 확인이 남은 항목 수."""
        return sum(self.listed(i) and not self.done(i) for i in (self.items.values() if items is None else items))

    def hinted(self) -> int:
        """확인이 남은 점검표 항목 가운데 자동으로 찾은 단서가 있는 항목 수."""
        return self.left(i for i in self.items.values() if lines.number(i.get("finding_count")))

    def ordered(self, items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        """먼저 볼 순서: 심각도, 드러난 값, 공격 난이도(서버가 준 order). 직접 확인만 남은 항목은 맨 뒤."""
        rank = {"high": 0, "medium": 1, "low": 2}
        return sorted(items, key=lambda i: (self.quiet(i), i.get("order") or [rank.get(str(i.get("severity")), 3)]))

    def remaining(self, item: dict[str, Any]) -> int | None:
        """다음 자동 점검까지 남은 초. 예약이 없으면 None."""
        if item.get("next_run") is None:
            return None
        now = time.monotonic()
        return max(0, round(float(item["next_run"]) - (now - self._received.get(str(item.get("id")), now))))

    def rows(self, item: dict[str, Any]) -> list[dict[str, Any]]:
        """근거 표. 서버의 상세 응답과 같은 함수로 여기서 만든다: 판정이 바뀔 때마다 상세를 다시 요청하지 않아도 되고 찾기가 모든 항목의 근거를 볼 수 있다."""
        return findings.rows(item, self.of(item), 10 ** 6)

    def notes(self, item: dict[str, Any]) -> list[str]:
        return findings.notes(item, self.of(item))

    def text(self, item: dict[str, Any]) -> str:
        """찾기 대상 글: 번호, 이름, 분류, 플랫폼, 기준 번호와 이름, 태그, 비고, 근거의 자리와 이름과 값."""
        iid = str(item.get("id"))
        seen = self._texts.get(iid)
        if seen is None or seen[0] is not item:
            ids = [str(item.get("masvs") or ""), *(str(s) for key in ("maswe", "mastg", "mtop10") for s in item.get(key) or [])]
            parts = [iid, item.get("title"), item.get("headline"), item.get("group"), item.get("group_title"), *(item.get("platform") or []), *ids,
                     *((self.standards.get(s) or {}).get("title") for s in ids), *(item.get("tags") or []), self.of(item).get("note"),
                     *(f"{r['where']} {r['name']} {r['value']}" for r in self.rows(item))]
            seen = self._texts[iid] = (item, clean(" ".join(str(p) for p in parts if p)).lower())
        return seen[1]
