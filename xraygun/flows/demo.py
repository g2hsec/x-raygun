"""시뮬레이션 트래픽 (DESIGN §6.12): 기기·프록시 없이 트래픽 분석 파이프라인 전체를 재현한다.

run() 시 운영자 세션 cap-demo(ca_trust=system, tls_floor_lowered=true, auto=false)를 열고 xraygun/demo/traffic/<platform>.har 를
현재 − 10분으로 시각을 옮겨 가져온 뒤 <platform>_events.jsonl (xraygun.flow/1 이벤트: pinned.demo.test TLS 실패, TLSv1.3/TLSv1.0 협상,
telemetry.demo.test:8081 평문 TCP)을 재생한다. 이후 20초마다 GET https://api.demo.test/v1/feed 1건과 이벤트 파일의 다음 이벤트 1건을
재생해 패널이 움직이게 한다. 모든 값은 가상(실제 수집과 같은 파이프라인 통과)이며 시각은 주입한 clock 으로 결정된다.
재시작 시 FlowService 와 같이 이전 기록(플로우·캡처 세션·마커·가져오기 기록)을 복원하고 cap-demo 를 재개한다: 초기 HAR 가져오기·이벤트
재생은 cap-demo 가 처음 만들어질 때만 수행하고, 피드 재생 번호는 복원된 피드 플로우 다음부터 이어진다 (E2E-10).
"""
from __future__ import annotations

import copy
import json
import os
import re
from pathlib import Path
from typing import Any

from .model import DEMO_SESSION_ID, EVENT_SCHEMA, parse_iso
from .service import FlowService

DEMO_TICK_S = 20.0
DEMO_REBASE_S = 600.0
DEMO_TOOL = "xraygun-demo"
DEMO_TOOL_VERSION = "1"
DEMO_SESSION_NAME = "시뮬레이션 캡처 (시스템 저장소 CA, TLS 최소 버전 하향)"
DEMO_FEED_HOST = "api.demo.test"
DEMO_USER_AGENT = {"android": "DemoApp/3.2.0 (Android 14; Pixel 7) okhttp/4.12.0", "ios": "DemoApp/3.2.0 CFNetwork/1494.0.7 Darwin/23.4.0"}
# 피드 요청의 가상 Bearer 토큰 (alg=HS256, exp 미래, 서명은 임의 값) → 저장 방식은 traffic.mask_mode 기준
DEMO_FEED_TOKEN = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZW1vLXVzZXItMDAxIiwiYXVkIjoiZGVtby1hcHAiLCJpYXQiOjE3OTQ1"
                   "MDAwMDAsImV4cCI6MTc5NzA5MjAwMH0.ZGVtby1zaWduYXR1cmUtbm90LXJlYWw")
DEMO_RESTORE_LOG = ("시뮬레이션 기록 복원: 플로우 {flows}건, 캡처 세션 {sessions}개 → cap-demo 재개, 초기 HAR·이벤트 재생 생략 "
                    "(피드 재생 {ticks}회 이후부터 계속)")
_FEED_PAGE_RX = re.compile(r"^/v1/feed\?page=(\d+)$")


def demo_traffic_dir() -> Path:
    """시뮬레이션 트래픽 픽스처 디렉터리 (xraygun/demo/traffic)."""
    return Path(__file__).resolve().parent.parent / "demo" / "traffic"


class DemoTraffic(FlowService):
    """FlowService 시뮬레이션. 재정의: _prepare_store(이전 기록 복원, FlowService 와 같음), _on_started(cap-demo 생성 또는 재개; 처음 만들
    때만 HAR 가져오기·이벤트 재생), _tick(20초 재생)."""

    def __init__(self, target: Any, config: Any, *, evidence_dir: str | os.PathLike[str] | None = None,
                 project_dir: str | os.PathLike[str] | None = None, clock: Any = None, fixtures_dir: str | os.PathLike[str] | None = None,
                 tick_seconds: float = DEMO_TICK_S, **kwargs: Any) -> None:
        description = kwargs.pop("description", None) or f"시뮬레이션 (xraygun-demo, 세션 {DEMO_SESSION_ID})"
        super().__init__(target, config, evidence_dir=evidence_dir, project_dir=project_dir, clock=clock, description=description,
                         **kwargs)
        self.fixtures_dir = Path(fixtures_dir) if fixtures_dir else demo_traffic_dir()
        self.demo_tick_seconds = float(tick_seconds)
        self.demo_ticks = 0
        self.demo_import_report: Any = None
        self._last_demo_tick: float | None = None
        self._demo_events: list[dict[str, Any]] | None = None
        self._demo_busy = False

    # ------------------------------------------------------------------ 픽스처
    def har_path(self) -> Path:
        return self.fixtures_dir / f"{self.platform}.har"

    def events_path(self) -> Path:
        return self.fixtures_dir / f"{self.platform}_events.jsonl"

    def load_events(self) -> list[dict[str, Any]]:
        """<platform>_events.jsonl 의 xraygun.flow/1 이벤트 (빈 줄·주석 줄 제외, 1회 읽어 보관)."""
        if self._demo_events is None:
            events: list[dict[str, Any]] = []
            path = self.events_path()
            if path.is_file():
                for line in path.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    evt = json.loads(line)
                    if isinstance(evt, dict) and evt.get("schema", EVENT_SCHEMA) == EVENT_SCHEMA:
                        events.append(evt)
            self._demo_events = events
        return list(self._demo_events)

    def _har_first_ts(self) -> float | None:
        try:
            doc = json.loads(self.har_path().read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return None
        stamps = [parse_iso(e.get("startedDateTime")) for e in (doc.get("log") or {}).get("entries") or [] if isinstance(e, dict)]
        stamps = [s for s in stamps if s is not None]
        return min(stamps) if stamps else None

    def restamp(self, evt: dict[str, Any], tick: int, index: int) -> dict[str, Any]:
        """이벤트 사본의 시각을 현재(+index×0.05초)로, flow_id 를 '<id>-t<tick>' 으로 바꾼다 (결정적 재생)."""
        out = copy.deepcopy(evt)
        now = float(self.clock.now()) + index * 0.05
        out["schema"] = EVENT_SCHEMA
        out["session"] = DEMO_SESSION_ID
        out["source"] = {"tool": DEMO_TOOL, "version": DEMO_TOOL_VERSION}
        for key in ("timestamp", "timestamp_created"):
            if key in out:
                out[key] = now
        if "timestamp" not in out and out.get("event") not in ("response", "error", "websocket_message"):
            out["timestamp"] = now
        if isinstance(out.get("error"), dict):
            out["error"]["timestamp"] = now
        for side in ("client", "server"):
            conn = out.get(side)
            if isinstance(conn, dict):
                for key in ("timestamp_start", "timestamp_tls_setup", "timestamp_tcp_setup"):
                    if conn.get(key) is not None:
                        conn[key] = now
                if conn.get("timestamp_end") is not None:
                    conn["timestamp_end"] = now + 0.5
        if out.get("flow_id"):
            out["flow_id"] = f"{out['flow_id']}-t{tick}"
        if isinstance(out.get("request"), dict):
            out["request"]["timestamp_start"] = now
            out["request"]["timestamp_end"] = now + 0.05
        if isinstance(out.get("response"), dict):
            out["response"]["timestamp_start"] = now + 0.1
            out["response"]["timestamp_end"] = now + 0.15
        return out

    def feed_event(self, tick: int) -> dict[str, Any]:
        """20초마다 재생하는 GET https://api.demo.test/v1/feed?page=<tick> 응답 이벤트 (가상 값)."""
        now = float(self.clock.now())
        conn_client = {"peername": ["127.0.0.1", 41000 + tick % 1000], "sockname": ["127.0.0.1", 8080], "tls": True,
                       "tls_version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "sni": DEMO_FEED_HOST, "alpn": "h2",
                       "timestamp_start": now}
        conn_server = {"peername": ["203.0.113.10", 443], "address": [DEMO_FEED_HOST, 443], "tls": True, "tls_version": "TLSv1.3",
                       "cipher": "TLS_AES_128_GCM_SHA256", "sni": DEMO_FEED_HOST, "alpn": "h2", "timestamp_start": now}
        body = json.dumps({"page": tick, "items": [{"id": f"post-{tick}-{i}", "title": f"공지 {tick}-{i}"} for i in range(1, 3)]},
                          ensure_ascii=False)
        path = f"/v1/feed?page={tick}"
        return {
            "schema": EVENT_SCHEMA, "event": "response", "session": DEMO_SESSION_ID, "source": {"tool": DEMO_TOOL, "version": DEMO_TOOL_VERSION},
            "flow_id": f"demo-feed-{tick}", "flow_type": "http", "timestamp_created": now, "client": conn_client, "server": conn_server,
            "request": {"method": "GET", "scheme": "https", "host": DEMO_FEED_HOST, "pretty_host": DEMO_FEED_HOST, "port": 443,
                        "path": path, "url": f"https://{DEMO_FEED_HOST}{path}", "http_version": "HTTP/2",
                        "headers": [["authorization", f"Bearer {DEMO_FEED_TOKEN}"],
                                    ["user-agent", DEMO_USER_AGENT.get(self.platform, DEMO_USER_AGENT["android"])],
                                    ["accept", "application/json"]],
                        "query": [["page", str(tick)]], "timestamp_start": now, "timestamp_end": now + 0.02,
                        "body": {"present": False, "size": 0}},
            "response": {"status_code": 200, "reason": "OK", "http_version": "HTTP/2",
                         "headers": [["content-type", "application/json; charset=utf-8"], ["cache-control", "no-store"]],
                         "timestamp_start": now + 0.1, "timestamp_end": now + 0.12,
                         "body": {"present": True, "size": len(body.encode("utf-8")), "decoded": True, "content_type": "application/json",
                                  "truncated": False, "encoding": "utf-8", "text": body}},
            "error": None, "websocket": None,
        }

    # ------------------------------------------------------------------ 생명주기 재정의
    def _prepare_store(self) -> None:
        """이전 실행 기록 복원 (FlowService 와 같음): 세션·마커·가져오기 기록·최신 플로우를 읽고 본문 저장소를 정리한다. 점검자가 시뮬레이션
        위에서 만든 캡처 세션·마커·가져오기 기록과 고정한 플로우가 재시작 뒤에도 남는다 (E2E-10)."""
        self.store.reload()
        self.store.prune_bodies()

    async def _on_started(self) -> None:
        existed = self.store.get_session(DEMO_SESSION_ID) is not None
        self.ensure_demo_session()
        if existed:
            self.demo_ticks = self.restored_ticks()
            self._log(DEMO_RESTORE_LOG.format(flows=self.store.stats()["flows"], sessions=len(self.store.sessions()), ticks=self.demo_ticks))
        else:
            await self.demo_import()
            await self.demo_replay()
        self._last_demo_tick = self.clock.monotonic()

    def restored_ticks(self) -> int:
        """복원된 피드 플로우(GET /v1/feed?page=N)의 최대 N: 재시작 뒤 재생 번호가 이어져 같은 flow_id 가 복원 플로우에 병합되지 않는다."""
        best = 0
        for flow in self.store.all_flows():
            m = _FEED_PAGE_RX.match(str((flow.request or {}).get("path") or ""))
            if m:
                best = max(best, int(m.group(1)))
        return best

    def ensure_demo_session(self) -> None:
        """cap-demo 를 운영자 세션(auto=false, ca_trust=system, tls_floor_lowered=true)으로 열거나 재개한다."""
        fields = {"name": DEMO_SESSION_NAME, "ca_trust": "system", "tls_floor_lowered": True, "proxy_reachable": True}
        if self.store.get_session(DEMO_SESSION_ID) is None:
            self.store.start_session(**self._session_context(id=DEMO_SESSION_ID, auto=False, **fields))
        else:
            active = self.store.active_session()
            if active is None or active.id != DEMO_SESSION_ID:
                self.store.resume_session(DEMO_SESSION_ID)
            self.store.update_session(DEMO_SESSION_ID, **fields)
        self._log(f"시뮬레이션 캡처 세션 {DEMO_SESSION_ID} (CA 신뢰 시스템 저장소, TLS 최소 버전 하향)")

    async def demo_import(self) -> Any:
        """<platform>.har 를 현재 − 10분 기준으로 옮겨 cap-demo 로 가져온다 (출처 xraygun-demo)."""
        path = self.har_path()
        if not path.is_file():
            self._log(f"시뮬레이션 HAR 없음: {path}", "warn")
            return None
        first = self._har_first_ts()
        shift = (float(self.clock.now()) - DEMO_REBASE_S - first) if first is not None else 0.0
        report, _state = await self._run_import(path, "har", session=DEMO_SESSION_ID, responses=None, ts_shift=shift, source_tool=DEMO_TOOL)
        self.demo_import_report = report
        return report

    async def demo_replay(self) -> int:
        """이벤트 파일 전체를 현재 시각으로 재생 → 처리 이벤트 수."""
        events = [self.restamp(evt, 0, i) for i, evt in enumerate(self.load_events())]
        if events:
            await self._process_batch((events, DEMO_SESSION_ID, None))
        return len(events)

    async def demo_tick(self) -> int:
        """20초 재생 1회: 피드 GET 1건 + 이벤트 파일의 다음 이벤트 1건 (순환) → 처리 이벤트 수."""
        self.demo_ticks += 1
        tick = self.demo_ticks
        events = [self.feed_event(tick)]
        file_events = self.load_events()
        if file_events:
            events.append(self.restamp(file_events[(tick - 1) % len(file_events)], tick, 1))
        await self._process_batch((events, DEMO_SESSION_ID, None))
        return len(events)

    def _tick(self) -> None:
        super()._tick()
        now = self.clock.monotonic()
        if self._last_demo_tick is None or self._demo_busy or self._stopping:
            return
        if now - self._last_demo_tick >= self.demo_tick_seconds:
            self._last_demo_tick = now
            self._demo_busy = True
            self._spawn(self._demo_tick_task())

    async def _demo_tick_task(self) -> None:
        try:
            await self.demo_tick()
        except Exception as e:  # noqa: BLE001
            self._log(f"시뮬레이션 트래픽 재생 오류: {type(e).__name__}: {e}", "warn")
        finally:
            self._demo_busy = False


__all__ = ["DemoTraffic", "demo_traffic_dir", "DEMO_TICK_S", "DEMO_REBASE_S", "DEMO_TOOL", "DEMO_SESSION_NAME", "DEMO_FEED_TOKEN",
           "DEMO_RESTORE_LOG"]
