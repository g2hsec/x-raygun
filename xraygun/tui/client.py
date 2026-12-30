"""화면이 쓰는 접속 하나. 단독 실행(같은 프로세스의 엔진)과 원격 서버 접속이 같은 메서드를 가진다.

이미 있던 기능(snapshot, events, set_status, run_item, run_all, report, evidence, hooks, hook_action, hook_events, flows, flow, flow_stats,
flows_import, flow_session, pin_evidence, description, close)은 xraygun.client 의 클라이언트가 그대로 답한다. 저장소, 덤프, 수동 확인처럼 REST
경로만 있는 기능은 여기의 메서드가 그 경로를 부른다. 단독 실행에서는 네트워크를 거치지 않고 같은 라우트를 프로세스 안에서 불러, 두 방식의 답과
거부 문구가 갈라지지 않게 한다. 실패는 모두 ServerError 이고 문구를 그대로 화면에 보일 수 있다.
"""
from __future__ import annotations

import asyncio
import functools
import inspect
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from ..client import ServerError, WsClient
from ..report import enrich_snapshot, render_json

NOT_HERE = "이 접속에서는 쓸 수 없는 기능"
LOCAL = "http://127.0.0.1"
SOURCE_MAX = 4 * 1024 * 1024      # 화면에서 여는 소스 파일의 크기
PINS_MAX = 200                    # JSON 보고서를 만들 때 서버에 남아 있는지 물어보는 지정 증적 수 (xraygun report 와 같음)


class TuiClient:
    """raw 는 InProcessClient(엔진을 가짐) 또는 WsClient. 그 밖의 객체는 가진 메서드까지만 동작한다."""

    def __init__(self, raw: Any) -> None:
        self.raw = raw
        self._rest: WsClient | None = raw if isinstance(raw, WsClient) else None

    def __getattr__(self, name: str) -> Any:
        found = getattr(self.raw, name)
        if not inspect.iscoroutinefunction(found):
            return found

        @functools.wraps(found)
        async def call(*args: Any, **kwargs: Any) -> Any:                # 접속이 끊긴 까닭을 request 와 같은 문구로
            try:
                return await found(*args, **kwargs)
            except httpx.HTTPError as e:
                raise ServerError(f"서버 응답 없음 ({e.__class__.__name__})") from e
        return call

    def _http(self) -> WsClient:
        """REST 요청을 보낼 접속. 단독 실행이면 처음 쓸 때 엔진의 라우트에 바로 연결한다."""
        if self._rest is None:
            engine = getattr(self.raw, "engine", None)
            if engine is None:
                raise ServerError(NOT_HERE)
            from ..server import create_app                              # 원격 접속에는 서버 모듈이 필요 없음
            self._rest = WsClient(LOCAL)
            self._rest._http = httpx.AsyncClient(transport=httpx.ASGITransport(create_app(engine, manage_lifecycle=False)), base_url=LOCAL, timeout=None)
        return self._rest

    async def request(self, method: str, path: str, body: dict[str, Any] | None = None, **params: Any) -> Any:
        """REST 경로를 직접 부른다. params 는 값이 있는 것만 주소에 붙는다."""
        extra: dict[str, Any] = {"json": body} if body is not None else {}
        query = {k: v for k, v in params.items() if v is not None}
        try:
            return await self._http()._json(method, path, **extra, **({"params": query} if query else {}))
        except httpx.HTTPError as e:
            raise ServerError(f"서버 응답 없음 ({e.__class__.__name__})") from e

    async def _get(self, path: str, **params: Any) -> httpx.Response:
        """JSON 이 아닌 답 (CSV, 스크립트 원문)."""
        try:
            r = await self._http()._http.get(path, params=params or None)
        except httpx.HTTPError as e:
            raise ServerError(f"서버 응답 없음 ({e.__class__.__name__})") from e
        if r.status_code >= 400:
            raise ServerError(r.json().get("detail", r.text) if "json" in r.headers.get("content-type", "") else r.text, status_code=r.status_code)
        return r

    async def close(self) -> None:
        if self._rest is not None and self._rest is not self.raw:
            await self._rest.close()
        await self.raw.close()

    # ------------------------------------------------------------ 점검한 코드
    async def source(self, file: str) -> str | None:
        """점검한 소스 파일의 글. 서버는 앱 코드를 제공하지 않으므로 단독 실행에서만 읽고, 원격 접속이면 None."""
        engine = getattr(self.raw, "engine", None)
        root = getattr(getattr(engine, "target", None), "source_dir", None)
        if not root:
            return None

        def read() -> str | None:
            base = Path(root).resolve()
            path = (base / file).resolve()
            if not path.is_relative_to(base) or not path.is_file() or path.stat().st_size > SOURCE_MAX:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        return await asyncio.to_thread(read)

    # ------------------------------------------------------------ 저장소
    async def stores(self) -> dict[str, Any]:
        """저장소 전체: source, stores[files[tables]], manual."""
        return await self.request("GET", "/api/stores")

    async def table(self, table_id: str, *, offset: int = 0, limit: int = 200, q: str = "", exposed: bool = False, sort: str = "", desc: bool = False) -> dict[str, Any]:
        return await self.request("GET", "/api/stores/table", id=table_id, offset=offset, limit=limit, q=q, exposed=exposed, sort=sort, desc=desc)

    async def cell(self, table_id: str, row: int, col: int) -> dict[str, Any]:
        return await self.request("GET", "/api/stores/cell", id=table_id, row=row, col=col)

    async def search_stores(self, q: str) -> dict[str, Any]:
        return await self.request("GET", "/api/stores/search", q=q)

    async def stored_values(self, *, offset: int = 0, limit: int = 200, q: str = "", marked: bool = False) -> dict[str, Any]:
        """모든 저장소의 값을 저장소 목록의 차례로 이은 목록."""
        return await self.request("GET", "/api/stores/values", offset=offset, limit=limit, q=q, marked=marked)

    async def mark(self, table_id: str, row: int, col: int, scope: str, label: str = "", rev: int | None = None) -> dict[str, Any]:
        """민감 표시. scope 는 value(같은 값이 저장된 모든 자리)나 name(이 파일의 이 이름), rev 는 그 행을 받을 때의 번호로 표가 그사이 바뀌었는지 서버가 확인한다."""
        return await self.request("POST", "/api/stores/mark", {"table": table_id, "row": row, "col": col, "scope": scope, "label": label, "rev": rev})

    async def unmark(self, mark_id: str) -> dict[str, Any]:
        """표시 해제. 등록한 시험 값이면 등록은 남는다."""
        return await self.request("DELETE", f"/api/values/{quote(mark_id, safe='')}")

    async def export_table(self, table_id: str) -> bytes:
        """표 하나의 CSV (UTF-8, BOM 포함). 저장할 자리는 화면이 정한다."""
        return (await self._get("/api/stores/export", id=table_id)).content

    async def read_stores(self) -> dict[str, Any]:
        """저장소 다시 읽기 시작. 끝나면 stores 이벤트가 온다."""
        return await self.request("POST", "/api/stores/refresh")

    async def cancel_stores(self) -> dict[str, Any]:
        return await self.request("POST", "/api/stores/cancel")

    async def watch_stores(self, on: bool) -> dict[str, Any]:
        return await self.request("POST", "/api/stores/watch", {"on": on})

    # ------------------------------------------------------------ [수동] 확인
    async def manual(self) -> dict[str, Any]:
        """직접 확인할 저장소의 전체 안내(경로, 방법, 판정 기준, 도구)와 저장된 결과."""
        return await self.request("GET", "/api/manual")

    async def save_manual(self, manual_id: str, result: str | None, note: str = "") -> dict[str, Any]:
        return await self.request("POST", f"/api/manual/{quote(manual_id, safe='')}", {"result": result, "note": note})

    # ------------------------------------------------------------ 덤프
    async def dumps(self) -> dict[str, Any]:
        """덤프 상태, 할 수 있는 종류, 지난 덤프 목록(dumps)."""
        return await self.request("GET", "/api/dumps")

    async def dump(self, name: str) -> dict[str, Any]:
        return await self.request("GET", f"/api/dumps/{quote(name, safe='')}")

    async def start_dump(self, **options: Any) -> dict[str, Any]:
        """options 는 POST /api/dumps 의 본문 (server.DumpStartBody)."""
        return await self.request("POST", "/api/dumps", options)

    async def cancel_dump(self) -> dict[str, Any]:
        return await self.request("POST", "/api/dumps/cancel")

    # ------------------------------------------------------------ 연결된 기기
    async def devices(self, refresh: bool = False) -> dict[str, Any]:
        """서버 PC 에 연결된 기기 전체와 준비 상태 (xraygun devices 와 같은 내용). refresh 는 방금 확인한 결과를 다시 쓰지 않고 새로 확인."""
        return await self.request("GET", "/api/devices", refresh=1 if refresh else None)

    # ------------------------------------------------------------ 후킹 스크립트 원문
    async def script_source(self, name: str) -> str:
        return (await self._get(f"/api/hooks/scripts/{quote(name, safe='')}/source")).text

    # ------------------------------------------------------------ 보고서, 도구
    async def report_text(self, sections: str | None = None) -> str:
        """Markdown 보고서. sections 는 넣을 부분을 쉼표로 이은 글 (report.SECTIONS 의 이름, None 이면 전체)."""
        return (await self._get("/api/report.md", **({} if sections is None else {"sections": sections}))).text

    async def report_json(self) -> str:
        """JSON 보고서. xraygun report --format json 과 같은 글: 스냅샷에 덤프, 직접 확인한 저장소, 캡처 세션, 서버 목록을 더한다."""
        async def listed(path: str, key: str = "") -> Any:
            try:
                got = await self.request("GET", path)
            except ServerError:                                          # 그 기능이 없는 서버: 보고서에서 그 부분만 빠진다
                return None
            return got.get(key) if key else got
        checked = await listed("/api/manual", "entries")
        snap = enrich_snapshot(await self.request("GET", "/api/snapshot"), dumps=await listed("/api/dumps", "dumps"),
                               stores=None if checked is None else [m for m in checked if m["result"] or m["note"]])
        traffic = snap.get("traffic")
        if isinstance(traffic, dict):
            for key, rows in (("session_list", await listed("/api/flows/sessions", "sessions")), ("host_rows", await listed("/api/flows/hosts"))):
                if isinstance(rows, list):
                    traffic[key] = rows
            pins = [p for item in snap.get("items") or [] for p in (item.get("state") or {}).get("pinned") or [] if p.get("kind") == "flow"]
            here: dict[str, bool] = {}
            for ref in list(dict.fromkeys(str(p.get("ref") or "") for p in pins))[:PINS_MAX]:
                try:
                    await self.raw.flow(ref)
                    here[ref] = True
                except ServerError as e:
                    if e.status_code == 404:
                        here[ref] = False
            for p in pins:
                if str(p.get("ref") or "") in here:
                    p["present"] = here[str(p.get("ref") or "")]
        return render_json(snap)

    async def tools(self) -> list[dict[str, Any]]:
        """직접 확인할 때 쓰는 도구: 이름, 용도, 설치 방법, 서버 PC 에 있는지."""
        return (await self.request("GET", "/api/knowledge")).get("tools") or []
