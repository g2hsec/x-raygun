"""서버/클라이언트 회귀 테스트 (SRV-01/02, UI-01/10/15, CORE-03): 교차 출처 차단, 잠금 항목 재점검 409, 스냅샷 이후
오래된 이벤트 건너뜀, uvicorn ws 구현 선택, 인프로세스 클라이언트의 잠금 처리, 대시보드·정적 파일·API 응답의 보안 헤더,
WsClient/InProcessClient 인터페이스 일치.

UI-15 의 브라우저 검증(실제 Chromium 에서 CSP 위반 0건, 행 렌더링, WebSocket 연결)은 Node Playwright 로 수행한다:
  xraygun serve --demo android --port <PORT> 실행 후 page.goto 하고 console error / securitypolicyviolation 이벤트가
  없는지, #items-body tr 이 채워지는지, #conn[data-state="connected"] 가 되는지 확인."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import inspect
import re
import warnings

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from xraygun.checklist import load_checklist
from xraygun.client import InProcessClient, ServerError, WsClient
from xraygun.engine import Engine
from xraygun.models import Status, Target
from xraygun.server import (CONTENT_SECURITY_POLICY, SECURITY_HEADERS, WEB_DIR, SecurityHeadersMiddleware, create_app,
                            is_loopback_host, make_uvicorn_server, origin_allowed)

FIXTURE = ROOT / "tests" / "fixtures" / "cli_checklist.yaml"
EVIL = {"Origin": "http://evil.example"}
TEST_HOSTS = ("testserver",)             # TestClient 기본 Host (create_app(allowed_hosts) 로 허용; 실제 서버는 IP·localhost·바인드 이름)


def make_engine() -> Engine:
    return Engine(load_checklist(str(FIXTURE)), Target(platform="android", package="com.example.demoapp", device="demo"),
                  run_on_start=False)


@pytest.fixture
def client():
    engine = make_engine()
    app = create_app(engine, allowed_hosts=TEST_HOSTS)
    with TestClient(app) as c:
        c.engine = engine  # type: ignore[attr-defined]
        yield c


# ---------------------------------------------------------------------------- SRV-01 / UI-01

def test_origin_allowed_rules():
    assert origin_allowed(None, "127.0.0.1:8765", "http")                       # CLI/TUI: Origin 없음
    assert origin_allowed("http://127.0.0.1:8765", "127.0.0.1:8765", "http")
    assert origin_allowed("http://localhost:8765", "localhost:8765", "ws")
    assert origin_allowed("https://x.example", "x.example:443", "https")         # 기본 포트 정규화
    assert origin_allowed("http://x.example:80", "x.example", "http")
    assert not origin_allowed("http://127.0.0.1:8794", "127.0.0.1:8765", "http")   # 다른 포트의 로컬 웹 도구
    assert not origin_allowed("http://evil.example", "127.0.0.1:8765", "http")
    assert not origin_allowed("null", "127.0.0.1:8765", "http")                 # file:// 페이지
    assert not origin_allowed("garbage", "127.0.0.1:8765", "http")
    assert origin_allowed("http://dash.internal:9000", "127.0.0.1:8765", "http", ["http://dash.internal:9000/"])
    assert not origin_allowed("http://other.internal:9000", "127.0.0.1:8765", "http", ["http://dash.internal:9000"])


def test_cross_origin_state_changes_are_rejected(client):
    assert client.post("/api/run-all", headers=EVIL).status_code == 403
    assert client.post("/api/run-all?include_locked=true", headers=EVIL).status_code == 403
    r = client.post("/api/items/STORAGE-01/status", json={"status": "pass", "by": "evil"}, headers=EVIL)
    assert r.status_code == 403 and "교차 출처" in r.json()["detail"]
    assert client.post("/api/items/RESILIENCE-01/run", headers=EVIL).status_code == 403
    assert client.engine.states["STORAGE-01"].status == Status.PENDING
    # 동일 출처(대시보드)와 Origin 없는 요청(CLI)은 허용
    assert client.post("/api/items/RESILIENCE-01/run", headers={"Origin": "http://testserver"}).status_code == 200
    assert client.post("/api/items/STORAGE-01/status", json={"status": "review", "by": "cli"}).status_code == 200
    # 읽기 전용 GET 은 영향 없음
    assert client.get("/api/snapshot", headers=EVIL).status_code == 200


def test_cross_origin_websocket_handshake_is_refused(client):
    with pytest.raises(WebSocketDisconnect) as ei:
        with client.websocket_connect("/ws", headers=EVIL) as ws:
            ws.receive_json()
    assert ei.value.code == 1008
    with client.websocket_connect("/ws", headers={"Origin": "http://testserver"}) as ws:
        assert ws.receive_json()["type"] == "snapshot"
    with client.websocket_connect("/ws") as ws:                                   # TUI/CLI: Origin 없음
        snap = ws.receive_json()
        assert snap["type"] == "snapshot" and isinstance(snap["seq"], int)


def test_allowed_origins_parameter():
    engine = make_engine()
    app = create_app(engine, allowed_origins=["http://dash.internal:9000"], allowed_hosts=TEST_HOSTS)
    with TestClient(app) as c:
        assert c.post("/api/run-all", headers={"Origin": "http://dash.internal:9000"}).status_code == 200
        assert c.post("/api/run-all", headers=EVIL).status_code == 403


# ---------------------------------------------------------------------------- CORE-03

def test_rerun_of_locked_item_requires_unlock(client):
    r = client.post("/api/items/STORAGE-01/status", json={"status": "pass", "note": "실증 확인", "by": "assessor"})
    assert r.status_code == 200 and r.json()["state"]["locked"] is True
    r = client.post("/api/items/STORAGE-01/run")
    assert r.status_code == 409 and "수동 판정 고정" in r.json()["detail"]
    st = client.engine.states["STORAGE-01"]
    assert st.status == Status.PASS and st.locked is True
    r = client.post("/api/items/STORAGE-01/run?unlock=true")
    assert r.status_code == 200 and r.json() == {"ok": True, "item": "STORAGE-01", "unlock": True}
    r = client.post("/api/items/STORAGE-03/run")                                    # 수동 항목
    assert r.status_code == 400 and r.json()["detail"] == "수동 점검 항목 (자동 점검 없음)"
    assert client.post("/api/items/NOPE-01/run").status_code == 404
    r = client.post("/api/items/STORAGE-02/status", json={"status": "bogus"})
    assert r.status_code == 400 and "습니다" not in r.json()["detail"]


def test_inprocess_client_refuses_locked_rerun_without_unlock():
    async def scenario():
        engine = make_engine()
        await engine.start()
        client = InProcessClient(engine)
        await client.set_status("RESILIENCE-01", "pass", None, by="tui")
        with pytest.raises(ServerError) as ei:
            await client.run_item("RESILIENCE-01")
        with pytest.raises(ServerError) as manual:
            await client.run_item("STORAGE-03")
        await client.run_item("RESILIENCE-01", unlock=True)
        for _ in range(100):
            if engine.states["RESILIENCE-01"].status not in (Status.PASS, Status.RUNNING) and "RESILIENCE-01" not in engine._running:
                break
            await asyncio.sleep(0.05)
        st = engine.states["RESILIENCE-01"]
        await engine.stop()
        return str(ei.value), str(manual.value), st

    err, manual, st = asyncio.run(scenario())
    assert "수동 판정 고정 항목" in err and "unlock" in err
    assert manual == "수동 점검 항목 (자동 점검 없음)"
    assert st.locked is False and st.status == Status.REVIEW


# ---------------------------------------------------------------------------- UI-10

class FakeWebSocket:
    """서버 /ws 핸들러를 직접 구동하는 가짜 WebSocket (수신 메시지는 inbound 큐로 주입)."""

    class _URL:
        scheme = "ws"

    def __init__(self, origin: str | None = None):
        self.headers = {"host": "127.0.0.1:8765", **({"origin": origin} if origin else {})}
        self.url = self._URL()
        self.inbound: asyncio.Queue = asyncio.Queue()
        self.sent: list[dict] = []
        self.closed: int | None = None
        self.accepted = False

    async def accept(self):
        self.accepted = True

    async def close(self, code=1000, reason=None):
        self.closed = code

    async def send_json(self, data):
        self.sent.append(data)

    async def receive_text(self):
        msg = await self.inbound.get()
        if msg is None:
            raise WebSocketDisconnect(1000)
        return msg


def _ws_endpoint(app):
    return next(r for r in app.routes if getattr(r, "path", "") == "/ws").endpoint


@pytest.mark.parametrize("ticks", [0, 1, 2, 3])
def test_ws_never_sends_item_events_older_than_a_fresher_snapshot(ticks):
    async def scenario():
        engine = make_engine()
        await engine.start()
        app = create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS)
        ws = FakeWebSocket()
        handler = asyncio.create_task(_ws_endpoint(app)(ws))
        for _ in range(20):
            if ws.sent:
                break
            await asyncio.sleep(0.01)
        assert ws.sent and ws.sent[0]["type"] == "snapshot"
        # 재접속 흐름 재현: 클라이언트가 snapshot 을 요청하는 사이에 상태가 바뀌어 item 이벤트가 큐에 쌓인다
        ws.inbound.put_nowait("snapshot")
        for _ in range(ticks):
            await asyncio.sleep(0)
        await engine.set_status("STORAGE-01", "fail", "실증", by="assessor")
        await asyncio.sleep(0.05)
        ws.inbound.put_nowait(None)
        await handler
        sent = list(ws.sent)
        await engine.stop()
        return sent

    sent = asyncio.run(scenario())
    last_snapshot_seq = 0
    for ev in sent:
        if ev["type"] == "snapshot":
            last_snapshot_seq = max(last_snapshot_seq, ev["seq"])
        else:
            assert ev["seq"] >= last_snapshot_seq, (ev["type"], ev["seq"], last_snapshot_seq)
    assert sum(1 for ev in sent if ev["type"] == "snapshot") == 2
    # 최종 상태는 어느 경로로든 전달된다: 두 번째 스냅샷 또는 그 이후 item 이벤트에 fail 이 반영
    final_states = [ev["item"]["state"]["status"] for ev in sent if ev["type"] == "item" and ev["item"]["id"] == "STORAGE-01"]
    snap_states = [next(it["state"]["status"] for it in ev["items"] if it["id"] == "STORAGE-01") for ev in sent if ev["type"] == "snapshot"]
    assert "fail" in final_states or snap_states[-1] == "fail"


def test_ws_handler_refuses_foreign_origin_before_accept():
    async def scenario():
        engine = make_engine()
        await engine.start()
        app = create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS)
        ws = FakeWebSocket(origin="http://127.0.0.1:8794")
        await _ws_endpoint(app)(ws)
        await engine.stop()
        return ws

    ws = asyncio.run(scenario())
    assert ws.accepted is False and ws.closed == 1008 and ws.sent == []


# ---------------------------------------------------------------------------- SRV-02

def test_uvicorn_server_uses_auto_ws_implementation_without_deprecation_warning():
    engine = make_engine()
    app = create_app(engine, allowed_hosts=TEST_HOSTS)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        server = make_uvicorn_server(app, "127.0.0.1", 0)
    assert server.config.ws == "auto"
    assert not [w for w in caught if "deprecated" in str(w.message).lower()]
    assert engine._startup_notes == []                                   # 루프백 바인드는 경고 없음


def test_non_loopback_bind_records_exposure_warning():
    engine = make_engine()
    make_uvicorn_server(create_app(engine, allowed_hosts=TEST_HOSTS), "0.0.0.0", 8765)
    assert engine._startup_notes and "네트워크에 노출" in engine._startup_notes[0][0]
    assert is_loopback_host("127.0.0.1") and is_loopback_host("localhost") and is_loopback_host("::1")
    assert not is_loopback_host("0.0.0.0") and not is_loopback_host("192.168.0.10")


def test_uvicorn_server_binds_ipv6_hosts_without_brackets_and_names_them_with_brackets():
    """P14-1(b): make_uvicorn_server 는 '[::1]'·'::1' 모두 uvicorn.Config(host='::1') 로 만든다 (asyncio·getaddrinfo 는 대괄호 표기를 해석하지
    못해 이전에는 '[::1]' 바인드가 실패). 노출 안내는 [주소]:포트 표기, 루프백 IPv6 는 안내 없음, IPv6 전체 바인드(::)는 노출 안내."""
    for spelling in ("[::1]", "::1", " [::1] "):
        engine = make_engine()
        server = make_uvicorn_server(create_app(engine, allowed_hosts=TEST_HOSTS), spelling, 8925)
        assert (server.config.host, server.config.port) == ("::1", 8925) and engine._startup_notes == [], spelling
    for spelling, shown in (("[2001:db8::5]", "[2001:db8::5]:8925"), ("2001:db8::5", "[2001:db8::5]:8925"), ("[::]", "[::]:8925"),
                            ("::", "[::]:8925"), ("", ":8925")):
        engine = make_engine()
        server = make_uvicorn_server(create_app(engine, allowed_hosts=TEST_HOSTS), spelling, 8925)
        assert server.config.host == spelling.strip().strip("[]"), spelling
        assert engine._startup_notes == [(f"서버가 {shown} 에 바인드됨 → 인증 없는 API·대시보드와 증적 원문이 네트워크에 노출, 격리된 진단망에서만 사용", "warn")]


# ---------------------------------------------------------------------------- UI-15 (보안 헤더)

REQUIRED_CSP = {"default-src 'self'", "script-src 'self'", "style-src 'self'", "object-src 'none'", "base-uri 'none'",
                "frame-ancestors 'none'"}


def _directives(csp: str) -> dict[str, str]:
    out = {}
    for part in csp.split(";"):
        name, _, value = part.strip().partition(" ")
        if name:
            out[name] = value.strip()
    return out


@pytest.mark.parametrize("path", ["/", "/static/js/main.js", "/static/css/base.css"])
def test_dashboard_and_static_responses_carry_security_headers(client, path):
    r = client.get(path)
    assert r.status_code == 200
    csp = r.headers["content-security-policy"]
    assert csp == CONTENT_SECURITY_POLICY
    directives = _directives(csp)
    assert {f"{k} {v}" for k, v in directives.items()} >= REQUIRED_CSP
    assert directives["connect-src"].startswith("'self'")                         # 동일 출처 WebSocket
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "*" not in csp
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert dict(SECURITY_HEADERS)["Content-Security-Policy"] == CONTENT_SECURITY_POLICY


def test_dashboard_files_have_a_fixed_type_and_are_revalidated(client, monkeypatch):
    """레지스트리가 .js 를 다른 형식으로 정한 PC 에서도 모듈이 실행되고, 업데이트 뒤 이전 화면 파일이 남지 않아야 한다."""
    monkeypatch.setattr("starlette.responses.guess_type", lambda *a, **k: ("text/plain", None))
    for path, kind in (("/static/js/main.js", "text/javascript"), ("/static/css/base.css", "text/css")):
        r = client.get(path)
        assert r.status_code == 200 and r.headers["content-type"] == f"{kind}; charset=utf-8" and r.headers["cache-control"] == "no-cache"
        again = client.get(path, headers={"If-None-Match": r.headers["etag"]})
        assert again.status_code == 304 and again.headers["cache-control"] == "no-cache"
    assert client.get("/").headers["cache-control"] == "no-cache"


def test_api_and_error_responses_carry_security_headers(client):
    for path, status in (("/api/snapshot", 200), ("/api/report.md", 200), ("/api/items/NOPE-01", 404)):
        r = client.get(path)
        assert r.status_code == status
        assert r.headers["content-security-policy"] == CONTENT_SECURITY_POLICY
        assert r.headers["x-content-type-options"] == "nosniff" and r.headers["referrer-policy"] == "no-referrer"
    missing = client.get("/static/missing.js")
    assert missing.status_code == 404 and missing.headers["x-content-type-options"] == "nosniff"


def test_security_headers_middleware_keeps_existing_headers_and_skips_websocket_scope():
    async def http_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"referrer-policy", b"same-origin"), (b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"ok"})

    seen = []

    async def ws_app(scope, receive, send):
        seen.append(send)

    async def run():
        sent = []

        async def send(msg):
            sent.append(msg)

        async def receive():
            return {"type": "http.request"}

        await SecurityHeadersMiddleware(http_app)({"type": "http", "method": "GET", "path": "/"}, receive, send)
        await SecurityHeadersMiddleware(ws_app)({"type": "websocket", "path": "/ws"}, receive, send)
        return sent, send

    sent, send = asyncio.run(run())
    headers = dict(sent[0]["headers"])
    assert headers[b"referrer-policy"] == b"same-origin"                          # 앱이 정한 값 우선
    assert headers[b"x-content-type-options"] == b"nosniff"
    assert headers[b"content-security-policy"] == CONTENT_SECURITY_POLICY.encode()
    assert sent[1] == {"type": "http.response.body", "body": b"ok"}
    assert seen == [send]                                                        # WebSocket 은 원래 send 그대로 전달


def test_index_html_is_compatible_with_strict_csp():
    """CSP 가 'unsafe-inline' 없이 성립하려면 index.html 에 인라인 스크립트·스타일·이벤트 핸들러가 없어야 한다."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "인라인 <script> 금지"
    assert "<style" not in html, "인라인 <style> 금지"
    assert not re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE), "인라인 이벤트 핸들러 금지"
    assert not re.search(r"\sstyle\s*=", html, re.IGNORECASE), "style 속성 금지"
    assert re.findall(r'<script type="module" src="([^"]+)">', html) == ["/static/js/main.js"]
    # theme.js 는 첫 화면이 다른 색으로 번쩍이지 않도록 본문보다 먼저 실행하는 일반 스크립트
    assert re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html) == ["/static/js/theme.js", "/static/js/main.js"]
    styles = re.findall(r'<link rel="stylesheet" href="([^"]+)">', html)
    assert "/static/css/base.css" in styles and all((WEB_DIR / s.removeprefix("/static/")).is_file() for s in styles)


# ---------------------------------------------------------------------------- 클라이언트 인터페이스 일치

CLIENT_METHODS = ("snapshot", "set_status", "run_item", "run_all", "report", "evidence", "events", "close",
                  # 후킹·트래픽 확장 (DESIGN §6.6 클라이언트 일치 목록)
                  "hooks", "hook_action", "hook_events", "flows", "flow", "flow_stats", "flows_import", "flow_session", "pin_evidence")


def test_ws_and_inprocess_clients_mirror_interface_and_docs():
    for name in CLIENT_METHODS:
        ws_sig, ip_sig = inspect.signature(getattr(WsClient, name)), inspect.signature(getattr(InProcessClient, name))
        assert list(ws_sig.parameters) == list(ip_sig.parameters), name
        assert [p.default for p in ws_sig.parameters.values()] == [p.default for p in ip_sig.parameters.values()], name
    assert inspect.signature(WsClient.hook_action).parameters["body"].default is None
    assert inspect.signature(WsClient.hook_events).parameters["limit"].default == 200
    assert inspect.signature(WsClient.flow).parameters["body"].default == "preview"
    assert inspect.signature(WsClient.pin_evidence).parameters["action"].default == "pin"
    assert inspect.signature(WsClient.run_item).parameters["unlock"].default is False
    assert inspect.signature(WsClient.run_all).parameters["include_locked"].default is False
    for cls in (WsClient, InProcessClient):
        assert "unlock" in (cls.run_item.__doc__ or ""), cls.__name__
        assert "include_locked" in (cls.run_all.__doc__ or ""), cls.__name__


def test_ws_client_run_requests_match_inprocess_semantics():
    async def scenario():
        engine = make_engine()
        await engine.start()
        app = create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS)
        ws = WsClient("http://testserver")
        await ws._http.aclose()
        ws._http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", timeout=30)
        ip = InProcessClient(engine)
        await ws.set_status("RESILIENCE-01", "pass", None, by="tui")
        with pytest.raises(ServerError) as ws_locked:
            await ws.run_item("RESILIENCE-01")
        with pytest.raises(ServerError) as ip_locked:
            await ip.run_item("RESILIENCE-01")
        with pytest.raises(ServerError) as ws_manual:
            await ws.run_item("STORAGE-03")
        with pytest.raises(ServerError) as ws_unknown:
            await ws.run_item("NOPE-01")
        await ws.run_item("RESILIENCE-01", unlock=True)
        for _ in range(100):
            if not engine.states["RESILIENCE-01"].locked and "RESILIENCE-01" not in engine._running:
                break
            await asyncio.sleep(0.05)
        unlocked = engine.states["RESILIENCE-01"].locked
        await ws.set_status("RESILIENCE-01", "pass", None, by="tui")
        await ws.run_all(include_locked=False)
        await asyncio.sleep(0.2)
        kept = engine.states["RESILIENCE-01"].locked
        await ws.run_all(include_locked=True)
        for _ in range(100):
            if not engine.states["RESILIENCE-01"].locked and not engine._running:
                break
            await asyncio.sleep(0.05)
        released = engine.states["RESILIENCE-01"].locked
        await ws.close()
        await engine.stop()
        return str(ws_locked.value), str(ip_locked.value), str(ws_manual.value), str(ws_unknown.value), unlocked, kept, released

    ws_locked, ip_locked, ws_manual, ws_unknown, unlocked, kept, released = asyncio.run(scenario())
    assert "수동 판정 고정 항목" in ws_locked and "unlock" in ws_locked
    assert ws_locked.replace("unlock=true", "unlock=True") == ip_locked            # 같은 거부 사유 (표기만 서버/파이썬 식)
    assert ws_manual == "수동 점검 항목 (자동 점검 없음)" and "알 수 없는 항목" in ws_unknown
    assert unlocked is False and kept is True and released is False


# ---------------------------------------------------------------------------- 강화 3차: 증적 파일 제공·기기 상태·device 이벤트

def _evidence_tree(tmp_path: Path) -> tuple[Path, Path]:
    ev = tmp_path / "evidence"
    shots = ev / "screenshots"
    shots.mkdir(parents=True)
    png = shots / "com.example.demoapp_20260101_120000_000000.png"
    png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
    outside = tmp_path / "secret.txt"
    outside.write_text("secret", encoding="utf-8")
    (ev / "link.txt").symlink_to(outside)
    (ev / "subdir").mkdir()
    return ev, png


def test_evidence_endpoint_serves_only_files_under_evidence_dir(tmp_path):
    ev, png = _evidence_tree(tmp_path)
    engine = make_engine()
    engine.target.evidence_dir = str(ev)
    rel = f"screenshots/{png.name}"
    engine.states["STORAGE-01"].results = {"adb.screenshot": {"status": "review", "summary": "화면 캡처 저장 → 수동 확인",
                                                              "data": {"files": [rel], "path": str(png)}, "evidence": []},
                                           "source.grep": {"status": "pass", "summary": "x → y", "data": {"files": "not-a-list"}}}
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS)) as c:
        r = c.get(f"/evidence/{rel}")
        assert r.status_code == 200 and r.content == png.read_bytes()
        assert r.headers["content-type"].startswith("image/png") and r.headers["cache-control"] == "no-store"
        assert r.headers["content-security-policy"] == CONTENT_SECURITY_POLICY and r.headers["x-content-type-options"] == "nosniff"
        for bad in (f"/evidence/..%2Fsecret.txt", "/evidence/screenshots/..%2F..%2Fsecret.txt", "/evidence//etc/passwd",
                    "/evidence/%2Fetc%2Fpasswd", "/evidence/link.txt", "/evidence/subdir", "/evidence/screenshots/none.png",
                    "/evidence/C:%5Cwindows%5Cwin.ini", "/evidence/screenshots%5C..%5C..%5Csecret.txt"):
            resp = c.get(bad)
            assert resp.status_code == 404, bad
            assert "증적 파일 없음" in resp.json()["detail"] and "secret" not in resp.text
        payload = c.get("/api/items/STORAGE-01").json()
        assert payload["files"] == [{"check": "adb.screenshot", "path": rel, "url": f"/evidence/{rel}"}]
        assert c.get(payload["files"][0]["url"]).status_code == 200
        snap_item = next(it for it in c.get("/api/snapshot").json()["items"] if it["id"] == "STORAGE-01")
        assert snap_item["files"] == payload["files"] and {"running", "queued", "device_wait"} <= set(snap_item)
    engine.target.evidence_dir = None
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS)) as c:
        assert c.get(f"/evidence/{rel}").status_code == 404                 # evidence_dir 미설정


def test_demo_item_files_all_resolve_to_evidence_files(tmp_path):
    """시뮬레이션 백엔드로 실행한 항목 페이로드의 files 는 evidence_dir 아래 실제 파일만 가리킨다 (모든 url 이 200).

    adb.prefs_plaintext 가 기기 측 파일명(shared_prefs/auth.xml 등)을 data["files"] 에 넣으면 대시보드·TUI 가 존재하지 않는
    /evidence/ 링크를 만들므로, 기기 측 목록은 device_files 로 분리한다.
    """
    from xraygun.config import load_project

    cfg = load_project(None, demo="android", host="127.0.0.1", port=0)
    cfg.target.evidence_dir = str(tmp_path / "evidence")
    engine = Engine(load_checklist(cfg.checklist), cfg.target, run_on_start=False, watch_inputs=False, device_poll=0)

    async def prep():
        await engine.start()
        for iid in ("STORAGE-01", "AUTH-08", "PLATFORM-13"):
            await engine.run_item(iid)
        await engine.stop()

    asyncio.run(prep())
    prefs = engine.states["STORAGE-01"].results["adb.prefs_plaintext"]
    assert prefs["data"]["device_files"] and "files" not in prefs["data"]
    with TestClient(create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS)) as c:
        checked = 0
        for iid in ("STORAGE-01", "AUTH-08", "PLATFORM-13"):
            payload = c.get(f"/api/items/{iid}").json()
            for f in payload["files"]:
                assert c.get(f["url"]).status_code == 200, (iid, f)
                checked += 1
        assert checked == 1  # adb.screenshot 의 PNG 만 증적 파일


def test_resolve_evidence_path_rules(tmp_path):
    from xraygun.engine import resolve_evidence_path
    ev, png = _evidence_tree(tmp_path)
    rel = f"screenshots/{png.name}"
    assert resolve_evidence_path(str(ev), rel) == png.resolve()
    assert resolve_evidence_path(str(ev), f"./screenshots//{png.name}") == png.resolve()
    assert resolve_evidence_path(str(ev), f"screenshots\\{png.name}") == png.resolve()     # Windows 구분자 수용
    for bad in ("", "../secret.txt", "screenshots/../../secret.txt", "/etc/passwd", "link.txt", "subdir", "C:/x", "..",
                "screenshots/none.png"):
        assert resolve_evidence_path(str(ev), bad) is None, bad
    assert resolve_evidence_path(None, rel) is None and resolve_evidence_path(str(tmp_path / "missing"), rel) is None


# ---------------------------------------------------------------------------- P13 검증 1차: 기록 중인 증적 다운로드 경합

class _GrowWhileSending:
    """/evidence/ 응답의 헤더·본문 조각을 보내는 순간마다 제공 중인 파일에 기록을 덧붙이는 ASGI 래퍼 (기록 중인 후킹 jsonl 재현).

    헤더(Content-Length)가 정해진 뒤 파일이 늘어나는 순서를 결정적으로 만든다: stat 뒤 파일 끝까지 읽던 FileResponse 는 여기서
    'Response content longer than Content-Length' 로 uvicorn 이 연결을 끊고 클라이언트는 빈 본문(IncompleteRead)을 받았음."""

    def __init__(self, app, path: Path, line: bytes):
        self.app, self.path, self.line = app, path, line
        self.state = app.state

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/evidence/"):
            await self.app(scope, receive, send)
            return

        async def grow_then_send(message):
            if message["type"] in ("http.response.start", "http.response.body"):
                with open(self.path, "ab") as f:
                    f.write(self.line * 3)
            await send(message)

        await self.app(scope, receive, grow_then_send)


def _fetch_raw(port: int, url: str) -> tuple[int, str | None, bytes]:
    import http.client

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.request("GET", url)
        resp = conn.getresponse()
        return resp.status, resp.getheader("Content-Length"), resp.read()
    finally:
        conn.close()


@pytest.mark.parametrize("path_kind", ["memory", "stream"])
def test_evidence_download_of_a_growing_jsonl_is_bounded_to_the_size_at_open(tmp_path, monkeypatch, caplog, path_kind):
    """P13 verify-r1 check 5: GET /evidence/<jsonl> 중 파일이 늘어나도 Content-Length 와 본문이 같고 본문은 연 시점 사본 (실제 uvicorn).

    memory: EVIDENCE_MEMORY_MAX 이하 → 한 번 읽은 사본. stream: 상한을 낮춰 BoundedFileResponse 가 작은 조각으로 연 시점 크기까지만
    전송 (조각마다 파일이 늘어남). 수정 전 코드는 세 요청 모두 IncompleteRead (0 bytes read) 와 서버 RuntimeError."""
    import logging
    import threading
    import time

    import xraygun.server as server_mod

    if path_kind == "stream":
        monkeypatch.setattr(server_mod, "EVIDENCE_MEMORY_MAX", 512)
        monkeypatch.setattr(server_mod.BoundedFileResponse, "chunk_size", 100)
    ev = tmp_path / "evidence"
    (ev / "hooks" / "hk-1").mkdir(parents=True)
    jsonl = ev / "hooks" / "hk-1" / "network_apis_android.jsonl"
    line = b'{"kind":"evidence","api":"okhttp3.Request","tags":["auth-header"]}\n'
    jsonl.write_bytes(line * 20)                                   # 1,340 B (stream 경로: 상한 512 B 초과)
    engine = make_engine()
    engine.target.evidence_dir = str(ev)
    app = create_app(engine, manage_lifecycle=False, allowed_hosts=("127.0.0.1",))
    server = make_uvicorn_server(_GrowWhileSending(app, jsonl, line), "127.0.0.1", 0)
    thread = threading.Thread(target=server.run, daemon=True)
    caplog.set_level(logging.ERROR, logger="uvicorn.error")
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started
        port = server.servers[0].sockets[0].getsockname()[1]
        for _ in range(3):
            size_at_open = jsonl.stat().st_size
            status, length, body = _fetch_raw(port, "/evidence/hooks/hk-1/network_apis_android.jsonl")
            assert status == 200 and length is not None
            assert int(length) == len(body) == size_at_open           # 덧붙은 기록은 이번 응답에 없음 (다음 요청에 포함)
            assert jsonl.read_bytes()[:len(body)] == body and body.endswith(b"\n")
            assert jsonl.stat().st_size > size_at_open                 # 전송 중 실제로 늘어났음
    finally:
        server.should_exit = True
        thread.join(10)
    assert not [r for r in caplog.records if "Content-Length" in r.getMessage() or r.exc_info], \
        [r.getMessage() for r in caplog.records]


def _drive_asgi(response) -> tuple[list[dict], BaseException | None]:
    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def run():
        try:
            await response({"type": "http", "method": "GET", "asgi": {"spec_version": "2.4"}}, receive, send)
        except BaseException as exc:  # noqa: BLE001 - 응답이 일으킨 예외를 그대로 비교
            return exc
        return None

    return sent, asyncio.run(run())


def test_evidence_snapshot_bounds_growth_survives_replacement_and_aborts_on_in_place_truncation(tmp_path):
    """open_evidence_snapshot 의 두 경로: 메모리 사본(연 시점 크기까지만 읽음)과 BoundedFileResponse (연 파일에서 그 크기까지만).
    원자적 교체(os.replace)는 연 파일에 영향 없음, 전송 중 제자리 절단은 짧은 본문을 완전한 응답처럼 끝내지 않고 예외로 중단,
    모든 경로에서 파일을 닫음."""
    import os

    from xraygun.server import EVIDENCE_SHRUNK_ERROR, BoundedFileResponse, open_evidence_snapshot

    path = tmp_path / "x.jsonl"
    path.write_bytes(b"a" * 300)
    size, data, fileobj = open_evidence_snapshot(path)
    assert (size, data, fileobj) == (300, b"a" * 300, None)

    size, data, fileobj = open_evidence_snapshot(path, memory_max=100)            # 스트림 경로
    assert size == 300 and data is None and not fileobj.closed
    with open(path, "ab") as f:
        f.write(b"b" * 50)                                                          # 연 뒤 덧붙은 기록
    response = BoundedFileResponse(fileobj, size, media_type="text/plain; charset=utf-8")
    response.chunk_size = 64
    assert response.headers["content-length"] == "300"
    sent, exc = _drive_asgi(response)
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    assert exc is None and body == b"a" * 300 and sent[-1]["more_body"] is False and fileobj.closed
    assert sent[0]["status"] == 200 and (b"content-length", b"300") in sent[0]["headers"]

    if os.name != "nt":                                                             # Windows 는 열린 파일 교체 불가
        size, _, fileobj = open_evidence_snapshot(path, memory_max=0)
        replacement = tmp_path / "x.jsonl.new"
        replacement.write_bytes(b"z" * 10)
        os.replace(replacement, path)                                               # 원자적 교체 → 연 파일(inode)은 이전 내용
        sent, exc = _drive_asgi(BoundedFileResponse(fileobj, size))
        assert exc is None and b"".join(m.get("body", b"") for m in sent[1:]) == b"a" * 300 + b"b" * 50

    path.write_bytes(b"c" * 400)
    size, _, fileobj = open_evidence_snapshot(path, memory_max=0)
    os.truncate(path, 120)                                                          # 제자리 절단 (xraygun 기록기는 하지 않음)
    response = BoundedFileResponse(fileobj, size)
    response.chunk_size = 100
    sent, exc = _drive_asgi(response)
    assert isinstance(exc, RuntimeError) and str(exc) == EVIDENCE_SHRUNK_ERROR and fileobj.closed
    assert sent[-1].get("more_body") is True                                      # 완료(more_body False) 신호를 보내지 않음

    empty = tmp_path / "empty.log"
    empty.write_bytes(b"")
    assert open_evidence_snapshot(empty, memory_max=0)[0] == 0                      # 0 B 는 메모리 경로 (상한 0 이하)


def test_evidence_route_answers_404_when_the_file_vanishes_between_resolve_and_open(tmp_path, monkeypatch):
    import xraygun.server as server_mod

    ev, png = _evidence_tree(tmp_path)
    engine = make_engine()
    engine.target.evidence_dir = str(ev)

    def vanished(path, **_kw):
        raise FileNotFoundError(str(path))

    monkeypatch.setattr(server_mod, "open_evidence_snapshot", vanished)
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS)) as c:
        resp = c.get(f"/evidence/screenshots/{png.name}")
        assert resp.status_code == 404 and "증적 파일 없음" in resp.json()["detail"]


def test_snapshot_and_device_endpoint_expose_device_environment_and_artifact(client):
    snap = client.get("/api/snapshot").json()
    assert {"device", "environment", "artifact", "engine"} <= set(snap)
    assert snap["device"]["connected"] is True and set(snap["device"]) == {"connected", "detail", "since"}
    assert snap["summary"]["device"] == snap["device"] and "queued" in snap["summary"]
    r = client.get("/api/device")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"device", "environment", "artifact", "engine"} and body["device"]["connected"] is True
    assert body["engine"]["max_parallel"] == 4
    assert client.get("/api/device", headers=EVIL).status_code == 200          # 읽기 전용


def test_ws_forwards_device_events():
    async def scenario():
        engine = make_engine()
        engine.device_poll = 0
        await engine.start()
        app = create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS)
        ws = FakeWebSocket()
        handler = asyncio.create_task(_ws_endpoint(app)(ws))
        for _ in range(50):
            if ws.sent:
                break
            await asyncio.sleep(0.01)
        await engine._set_device(False, "기기 미연결 또는 상태 비정상 (adb get-state: error: no devices)")
        await engine._set_device(True, "ok")
        for _ in range(500):                                                          # 점검 환경 수집은 연결 뒤에 따로 돌고, PC 에 따라 0.1초를 넘김
            if {(e["device"]["connected"], bool(e.get("environment"))) for e in ws.sent if e["type"] == "device"} >= {(False, False), (True, False), (True, True)}:
                break
            await asyncio.sleep(0.01)
        ws.inbound.put_nowait(None)
        await handler
        sent = list(ws.sent)
        await engine.stop()
        return sent

    sent = asyncio.run(scenario())
    device = [e for e in sent if e["type"] == "device" and "environment" not in e]   # 점검 환경 수집 이벤트는 별도
    assert [e["device"]["connected"] for e in device] == [False, True]
    assert any(e["type"] == "device" and e.get("environment", {}).get("check") == "adb.device_info" for e in sent)
    assert device[0]["device"]["detail"].startswith("기기 미연결") and device[1]["device"]["detail"] == "demo(시뮬레이션)"
    assert all(isinstance(e["ts"], str) and isinstance(e["seq"], int) for e in device)
    logs = [e["log"]["msg"] for e in sent if e["type"] == "log"]
    assert any(m.startswith("기기 연결 해제: ") for m in logs) and any(m == "기기 연결됨: demo(시뮬레이션)" for m in logs)


def test_clients_expose_evidence_files_with_same_semantics(tmp_path):
    ev, png = _evidence_tree(tmp_path)
    rel = f"screenshots/{png.name}"

    async def scenario():
        engine = make_engine()
        engine.target.evidence_dir = str(ev)
        await engine.start()
        app = create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS)
        ws = WsClient("http://testserver")
        await ws._http.aclose()
        ws._http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", timeout=30)
        ip = InProcessClient(engine)
        got = (await ws.evidence(rel), await ip.evidence(rel), await ws.evidence(f"screenshots\\{png.name}"))
        errors = []
        for client_obj in (ws, ip):
            for bad in ("../secret.txt", "link.txt", "screenshots/none.png"):
                with pytest.raises(ServerError) as ei:
                    await client_obj.evidence(bad)
                errors.append(str(ei.value))
        await ws.close()
        await engine.stop()
        return got, errors

    got, errors = asyncio.run(scenario())
    assert got == (png.read_bytes(),) * 3
    assert all(e == "증적 파일 없음 (evidence_dir 아래의 기존 파일만 제공)" for e in errors) and len(errors) == 6
    for name in ("evidence",):
        assert list(inspect.signature(getattr(WsClient, name)).parameters) == list(inspect.signature(getattr(InProcessClient, name)).parameters)


# --------------------------------------------------------------------------- gap-hunt round 1 (surface): U24

def test_import_scope_detail_names_the_allowed_directories(tmp_path):
    """U24: 가져오기 경로 거부(400)는 설정 키 이름만이 아니라 실제 허용 디렉터리(절대 경로)와 추가 방법을 적는다."""
    from types import SimpleNamespace

    from xraygun.server import IMPORT_SCOPE_DETAIL, import_roots, import_scope_detail

    svc = SimpleNamespace(config=SimpleNamespace(import_dirs=[str(tmp_path / "exports"), str(tmp_path / "exports")]),
                          project_dir=str(tmp_path / "proj"), evidence_dir=str(tmp_path / "proj" / "evidence"))
    roots = import_roots(svc)
    assert roots == [str((tmp_path / "exports").resolve()), str((tmp_path / "proj").resolve()), str((tmp_path / "proj" / "evidence").resolve())]
    detail = import_scope_detail(svc)
    assert detail.startswith(IMPORT_SCOPE_DETAIL) and f"(허용 디렉터리: {roots[0]} ; {roots[1]} ; {roots[2]} → 다른 위치는 traffic.import_dirs 에 추가)" in detail
    assert import_scope_detail(object()) == IMPORT_SCOPE_DETAIL                      # 디렉터리를 모르는 서비스는 기본 문구
    assert import_roots(SimpleNamespace(config=None, project_dir=None, evidence_dir="")) == []


def test_ws_cleanup_consumes_the_disconnect_of_a_finished_receive():
    """VERIFY-r2 메모 1: 이벤트 전송 중 클라이언트가 끊으면 receive_text() future 가 WebSocketDisconnect 로 끝난 채 남는다. settle_futures 가
    그 예외를 소비하므로 가비지 수집 때 'Task exception was never retrieved' 가 출력되지 않는다 (대조: 소비하지 않은 future 는 출력)."""
    import gc

    from xraygun.server import settle_futures

    async def main() -> list[str]:
        loop = asyncio.get_running_loop()
        seen: list[str] = []
        loop.set_exception_handler(lambda _loop, ctx: seen.append(str(ctx.get("message"))))

        async def disconnected() -> str:
            raise WebSocketDisconnect(1000)

        async def pending() -> str:
            await asyncio.sleep(3600)
            return "never"

        recv = asyncio.ensure_future(disconnected())
        get = asyncio.ensure_future(pending())
        unsettled = asyncio.ensure_future(disconnected())
        for _ in range(3):
            await asyncio.sleep(0)
        assert recv.done() and unsettled.done() and not get.done()
        settle_futures(recv, get, None)
        await asyncio.sleep(0)
        assert get.cancelled()
        del recv, get
        gc.collect()
        assert not seen, seen                       # 정리한 future 는 경고 없음
        del unsettled
        gc.collect()
        return seen

    seen = asyncio.run(main())
    assert any("never retrieved" in message for message in seen)    # 대조군: 정리하지 않으면 경고가 난다 (시험이 실제로 검출함)
