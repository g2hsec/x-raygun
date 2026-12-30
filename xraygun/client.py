"""서버 API 클라이언트 (TUI / CLI 명령에서 사용). 엔진 인프로세스 클라이언트도 제공.

두 클라이언트는 같은 메서드 이름·기본값을 가진다 (tests/test_core_server.py 의 인터페이스 일치 검사): snapshot / set_status /
run_item / run_all / report / evidence / events / close 와 후킹·트래픽 확장 hooks / hook_action / hook_events / flows / flow /
flow_stats / flows_import / flow_session / pin_evidence. 서버의 4xx 거부는 ServerError(detail 문구)로 일으킨다.
"""
from __future__ import annotations

import json
import ssl
from functools import lru_cache
from typing import Any, AsyncIterator
from urllib.parse import quote

import httpx
import websockets

from .engine import Engine, resolve_evidence_path

EVIDENCE_NOT_FOUND = "증적 파일 없음 (evidence_dir 아래의 기존 파일만 제공)"
HOOK_ACTIONS: tuple[str, ...] = ("attach", "detach", "restart", "import", "probe", "load", "unload", "post")
HOOK_SCRIPT_ACTIONS: tuple[str, ...] = ("load", "unload", "post")


@lru_cache(maxsize=1)
def _tls() -> ssl.SSLContext:
    """모든 클라이언트가 함께 쓰는 TLS 설정. 인증서 목록을 읽는 데 0.2초쯤 걸려 요청마다 새로 만들지 않는다."""
    return httpx.create_ssl_context()


class ServerError(RuntimeError):
    """서버 거부: 메시지는 detail 문구, status_code 는 HTTP 상태(인프로세스는 같은 값), issues 는 422 응답의 검사 결과 목록
    [{level, line, message}] (훅 스크립트 검증 실패 시 어느 줄이 문제인지 호출부가 보여 줄 수 있게)."""

    def __init__(self, message: str, *, status_code: int | None = None, issues: list[dict[str, Any]] | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.issues = [dict(i) for i in (issues or []) if isinstance(i, dict)]


def hook_action_path(action: str, name: str | None = None) -> str:
    """후킹 명령 → REST 경로. attach|detach|restart|import|probe 는 /api/hooks/{action}, load|unload|post 는
    /api/hooks/scripts/{name}/{action}. 알 수 없는 action·이름 누락은 ServerError (서버의 400 과 같은 문구)."""
    if action not in HOOK_ACTIONS:
        raise ServerError(f"알 수 없는 action: {action}")
    if action in HOOK_SCRIPT_ACTIONS:
        if not name:
            raise ServerError(f"스크립트 이름 필요 ({action})")
        return f"/api/hooks/scripts/{quote(str(name), safe='')}/{action}"
    return f"/api/hooks/{action}"


def _detail(r: httpx.Response) -> str:
    try:
        data = r.json()
    except ValueError:
        return r.text
    if isinstance(data, dict):
        detail = data.get("detail", r.text)
        return detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
    return r.text


def _issues(r: httpx.Response) -> list[dict[str, Any]]:
    """오류 응답 본문의 issues 목록 (422 훅 스크립트 검증 실패). 없거나 해석 불가면 빈 목록."""
    try:
        data = r.json()
    except ValueError:
        return []
    items = data.get("issues") if isinstance(data, dict) else None
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


class WsClient:
    """실행 중인 x-raygun 서버에 HTTP/WebSocket 으로 접속."""

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        ws_base = self.base_url.replace("http://", "ws://").replace("https://", "wss://")
        self.ws_url = f"{ws_base}/ws"
        self._http = httpx.AsyncClient(base_url=self.base_url, timeout=30, verify=_tls())

    @property
    def description(self) -> str:
        return self.base_url

    async def _json(self, method: str, path: str, **kwargs: Any) -> Any:
        """요청 후 JSON 반환. 4xx/5xx 는 ServerError(detail)."""
        r = await self._http.request(method, path, **kwargs)
        if r.status_code >= 400:
            raise ServerError(_detail(r), status_code=r.status_code, issues=_issues(r))
        return r.json()

    async def snapshot(self) -> dict[str, Any]:
        r = await self._http.get("/api/snapshot")
        r.raise_for_status()
        return r.json()

    async def set_status(self, item_id: str, status: str | None, note: str | None = None, by: str = "tui") -> dict[str, Any]:
        r = await self._http.post(f"/api/items/{item_id}/status", json={"status": status, "note": note, "by": by})
        if r.status_code >= 400:
            raise ServerError(r.text)
        return r.json()

    async def run_item(self, item_id: str, unlock: bool = False) -> None:
        """항목 재점검 요청. 수동 판정 고정 항목은 unlock=True 일 때만 실행되며, 아니면 서버가 409 로 거부한다."""
        r = await self._http.post(f"/api/items/{item_id}/run", params={"unlock": "true"} if unlock else None)
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise ServerError(detail)

    async def run_all(self, include_locked: bool = False) -> None:
        """전체 자동 점검 요청 (POST /api/run-all). include_locked=True 이면 수동 판정 고정 항목도 잠금 해제 후 실행."""
        r = await self._http.post("/api/run-all", params={"include_locked": str(include_locked).lower()})
        r.raise_for_status()

    async def report(self, sections: str | None = None) -> str:
        """Markdown 보고서 (GET /api/report.md). sections 는 넣을 절의 id 를 쉼표로 이은 글, None 이면 전체. 모르는 id 는 ServerError(400 문구)."""
        r = await self._http.get("/api/report.md", params=None if sections is None else {"sections": sections})
        if r.status_code >= 400:
            raise ServerError(_detail(r), status_code=r.status_code)
        return r.text

    async def evidence(self, path: str) -> bytes:
        """증적 파일 내용 (GET /evidence/<evidence_dir 기준 상대 경로>). 없거나 evidence_dir 밖이면 ServerError.

        경로 구분자는 %2F 로 인코딩해 HTTP 클라이언트가 `..` 구간을 정규화하지 않도록 하고(서버가 거부), `..` 구간은 요청 전에 거부한다.
        """
        rel = str(path).replace("\\", "/").lstrip("/")
        if not rel or any(part == ".." for part in rel.split("/")):
            raise ServerError(EVIDENCE_NOT_FOUND)
        r = await self._http.get("/evidence/" + quote(rel, safe=""))
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise ServerError(detail)
        return r.content

    async def events(self) -> AsyncIterator[dict[str, Any]]:
        """스냅샷 이후의 실시간 이벤트 스트림 (첫 메시지는 snapshot, 이후 item / log / device / hook / hook_events / flows 이벤트)."""
        async with websockets.connect(self.ws_url, max_size=16 * 1024 * 1024) as ws:
            async for raw in ws:
                yield json.loads(raw)

    # ------------------------------------------------------------------ 후킹
    async def hooks(self) -> dict[str, Any]:
        """후킹 서비스 상태 + 스크립트 목록 (GET /api/hooks). 서비스 비활성이면 ServerError(404 문구)."""
        return await self._json("GET", "/api/hooks")

    async def hook_action(self, action: str, name: str | None = None, body: dict | None = None) -> dict[str, Any]:
        """후킹 명령: attach|detach|restart|import|probe (name 불필요), load|unload|post (name 필수). body 는 서버 본문
        ({"mode"}, {"session"}, {"params"}, {"message"})."""
        return await self._json("POST", hook_action_path(action, name), json=dict(body or {}))

    async def hook_events(self, script: str | None = None, item: str | None = None, since: int = 0, limit: int = 200) -> dict[str, Any]:
        """후킹 이벤트 조회 (GET /api/hooks/events) → {"events": [...], "last_seq": n}."""
        params: dict[str, Any] = {"since": int(since), "limit": int(limit)}
        if script:
            params["script"] = script
        if item:
            params["item"] = item
        return await self._json("GET", "/api/hooks/events", params=params)

    # ------------------------------------------------------------------ 트래픽
    async def flows(self, **filters: Any) -> dict[str, Any]:
        """플로우 목록 (GET /api/flows?session=&host=&kind=&scheme=&status=&tag=&attr_min=&since=&until=&q=&limit=&offset=&order=)
        → {"total", "flows"}."""
        params = {k: v for k, v in filters.items() if v is not None}
        return await self._json("GET", "/api/flows", params=params)

    async def flow(self, flow_id: str, body: str = "preview") -> dict[str, Any]:
        """플로우 상세 (GET /api/flows/{id}?body=preview|full)."""
        return await self._json("GET", f"/api/flows/{quote(str(flow_id), safe='')}", params={"body": body})

    async def flow_stats(self, session: str | None = None) -> dict[str, Any]:
        return await self._json("GET", "/api/flows/stats", params={"session": session} if session else None)

    async def flows_import(self, path: str, kind: str | None = None, session: str | None = None,
                           responses: str | None = None, force: bool = False) -> dict[str, Any]:
        """내보내기 파일 가져오기 (POST /api/flows/import) → ImportReport 사전. force 는 같은 내용(sha256 일치)의 재가져오기 허용."""
        return await self._json("POST", "/api/flows/import", json={"path": str(path), "kind": kind, "session": session,
                                                                   "responses": responses, "force": bool(force)})

    async def flow_session(self, action: str, **fields: Any) -> dict[str, Any]:
        """캡처 세션 명령 (POST /api/flows/session: start|stop|update|mark|resume) → CaptureSession 사전."""
        return await self._json("POST", "/api/flows/session", json={"action": action, **{k: v for k, v in fields.items() if v is not None}})

    async def pin_evidence(self, item_id: str, kind: str, ref: str, note: str | None = None, action: str = "pin") -> dict[str, Any]:
        """플로우(kind=flow)·후킹 이벤트(kind=hook, ref=<세션>:<seq>)를 항목의 수동 지정 증적으로 기록·해제 (POST /api/items/{id}/pins)."""
        return await self._json("POST", f"/api/items/{quote(str(item_id), safe='')}/pins",
                                json={"action": action, "kind": kind, "ref": ref, "note": note})

    async def close(self) -> None:
        await self._http.aclose()


class InProcessClient:
    """같은 프로세스의 Engine 을 직접 사용하는 클라이언트 (standalone TUI / 테스트).

    WsClient 와 같은 인터페이스(snapshot / set_status / run_item(unlock) / run_all(include_locked) / report / evidence /
    events / close / hooks / hook_action / hook_events / flows / flow / flow_stats / flows_import / flow_session / pin_evidence)를
    제공하며, 서버의 400/404/409 응답에 해당하는 거부는 ServerError 로 일으킨다 (서버 모듈의 공유 함수를 그대로 호출).
    """

    def __init__(self, engine: Engine):
        self.engine = engine

    @property
    def description(self) -> str:
        return "in-process"

    async def snapshot(self) -> dict[str, Any]:
        return self.engine.snapshot()

    async def set_status(self, item_id: str, status: str | None, note: str | None = None, by: str = "tui") -> dict[str, Any]:
        await self.engine.set_status(item_id, status, note, by=by)
        return self.engine.item_payload(item_id)

    async def run_item(self, item_id: str, unlock: bool = False) -> None:
        """항목 재점검 요청. 수동 판정 고정 항목은 unlock=True 일 때만 실행되며, 아니면 ServerError (서버의 409 와 동일)."""
        if item_id not in self.engine.items:
            raise ServerError(f"알 수 없는 항목: {item_id}")
        if not self.engine.items[item_id].checks:
            raise ServerError("수동 점검 항목 (자동 점검 없음)")
        if self.engine.states[item_id].locked and not unlock:
            raise ServerError("수동 판정 고정 항목 → 잠금 유지 (자동 결과로 교체하려면 unlock=True 지정)")
        self.engine._spawn(self.engine.run_item(item_id, by="request", unlock=unlock))

    async def run_all(self, include_locked: bool = False) -> None:
        """전체 자동 점검 요청. include_locked=True 이면 수동 판정 고정 항목도 잠금 해제 후 실행 (WsClient.run_all 과 동일)."""
        self.engine._spawn(self.engine.run_all(by="request", include_locked=include_locked))

    async def report(self, sections: str | None = None) -> str:
        """Markdown 보고서 (서버 GET /api/report.md 와 같은 함수로 만든다). sections 는 WsClient.report 와 같다."""
        return await self._acall(self._api().report_markdown, self.engine, sections)

    async def evidence(self, path: str) -> bytes:
        """증적 파일 내용 (evidence_dir 기준 상대 경로). 없거나 evidence_dir 밖이면 ServerError (서버의 404 와 동일)."""
        full = resolve_evidence_path(self.engine.target.evidence_dir, path)
        if full is None:
            raise ServerError(EVIDENCE_NOT_FOUND)
        return full.read_bytes()

    async def events(self) -> AsyncIterator[dict[str, Any]]:
        """엔진 이벤트 스트림 (첫 원소 snapshot, 이후 item / log / device / hook / hook_events / flows 이벤트)."""
        q = self.engine.subscribe()
        try:
            yield self.engine.snapshot()
            while True:
                yield await q.get()
        finally:
            self.engine.unsubscribe(q)

    @staticmethod
    def _api():
        from . import server
        return server

    def _call(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except self._api().ApiError as e:
            raise ServerError(e.detail, status_code=e.status_code, issues=e.extra.get("issues")) from e

    async def _acall(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return await fn(*args, **kwargs)
        except self._api().ApiError as e:
            raise ServerError(e.detail, status_code=e.status_code, issues=e.extra.get("issues")) from e

    # ------------------------------------------------------------------ 후킹
    async def hooks(self) -> dict[str, Any]:
        """후킹 서비스 상태 + 스크립트 목록. 서비스 비활성이면 ServerError(404 문구)."""
        return self._call(self._api().hooks_status, self.engine)

    async def hook_action(self, action: str, name: str | None = None, body: dict | None = None) -> dict[str, Any]:
        """후킹 명령: attach|detach|restart|import|probe (name 불필요), load|unload|post (name 필수). body 는 서버 본문과 동일."""
        hook_action_path(action, name)                      # WsClient 와 같은 400 문구 (알 수 없는 action, 이름 누락)
        return await self._acall(self._api().hook_command, self.engine, action, name, dict(body or {}))

    async def hook_events(self, script: str | None = None, item: str | None = None, since: int = 0, limit: int = 200) -> dict[str, Any]:
        """후킹 이벤트 조회 → {"events": [...], "last_seq": n}."""
        return self._call(self._api().hook_events, self.engine, script, item, None, since, limit)

    # ------------------------------------------------------------------ 트래픽
    async def flows(self, **filters: Any) -> dict[str, Any]:
        """플로우 목록 (필터: session, host, kind, scheme, status, tag, attr_min, since, until, q, limit, offset, order) → {"total", "flows"}."""
        return self._call(self._api().flows_query, self.engine, **filters)

    async def flow(self, flow_id: str, body: str = "preview") -> dict[str, Any]:
        """플로우 상세 (body=preview|full)."""
        return self._call(self._api().flow_detail, self.engine, flow_id, body)

    async def flow_stats(self, session: str | None = None) -> dict[str, Any]:
        return self._call(self._api().flow_stats, self.engine, session)

    async def flows_import(self, path: str, kind: str | None = None, session: str | None = None,
                           responses: str | None = None, force: bool = False) -> dict[str, Any]:
        """내보내기 파일 가져오기 → ImportReport 사전. force 는 같은 내용(sha256 일치)의 재가져오기 허용."""
        return await self._acall(self._api().flow_import, self.engine, str(path), kind, session, responses, force=bool(force))

    async def flow_session(self, action: str, **fields: Any) -> dict[str, Any]:
        """캡처 세션 명령 (start|stop|update|mark|resume) → CaptureSession 사전."""
        return await self._acall(self._api().flow_session_action, self.engine, action, **fields)

    async def pin_evidence(self, item_id: str, kind: str, ref: str, note: str | None = None, action: str = "pin") -> dict[str, Any]:
        """플로우(kind=flow)·후킹 이벤트(kind=hook, ref=<세션>:<seq>)를 항목의 수동 지정 증적으로 기록·해제."""
        return self._call(self._api().pin_evidence, self.engine, item_id, kind, ref, note, action)

    async def close(self) -> None:
        return None


def sync_client(base_url: str) -> httpx.Client:
    return httpx.Client(base_url=base_url.rstrip("/"), timeout=30, verify=_tls())
