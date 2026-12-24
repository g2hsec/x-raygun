"""트래픽 시험용 가짜 (DESIGN §9.1, G3): FakeAddonClient.

FakeAddonClient 는 mitmdump 애드온(xraygun.proxy_addon.XraygunForwarder)이 보내는 xraygun.flow/1 이벤트·배치 본문을 흉내 낸다.
- 이벤트 생성기: response / error / websocket_message / tls_failed_client / tls_established_client / tcp_end / tcp_error (애드온의
  _conn·_body 모양: client/server 연결 사전, 본문 서술자 {present, size, decoded, sha256, content_type, truncated, encoding, text}).
- post(events): batch_size 단위 {"schema": "xraygun.flow/1", "events": [...]} 본문을 TestClient(또는 같은 post(url, content=, headers=)
  인터페이스)에 POST 한다. 8 KiB 를 넘으면 gzip, Authorization: Bearer 토큰, User-Agent: xraygun-mitm-forwarder/<버전>.
- send(service, events): 서버 없이 FlowService.ingest 로 직접 보낸다 (봉투 검사·대기열 경로 시험용).
기록: sent (보낸 본문 사전), responses (post 응답).
"""
from __future__ import annotations

import gzip
import hashlib
import itertools
import json
from pathlib import Path
from typing import Any, Iterable

SCHEMA = "xraygun.flow/1"
FORWARDER_VERSION = "12.3.1"
GZIP_OVER = 8 * 1024
_IDS = itertools.count(1)


def body(text: str | bytes | None = None, *, content_type: str = "application/json", binary: bool = False, truncated: bool = False,
         streamed: bool = False) -> dict[str, Any]:
    """애드온 본문 서술자. binary=True 면 base64 (text 는 bytes 또는 문자열)."""
    if streamed:
        return {"present": False, "streamed": True, "size": None}
    if text is None:
        return {"present": False, "size": 0}
    raw = text if isinstance(text, bytes) else str(text).encode("utf-8")
    desc: dict[str, Any] = {"present": True, "size": len(raw), "decoded": True, "sha256": hashlib.sha256(raw).hexdigest(),
                            "content_type": content_type, "truncated": truncated}
    if binary:
        import base64
        desc["encoding"] = "base64"
        desc["text"] = base64.b64encode(raw).decode("ascii")
    else:
        desc["encoding"] = "utf-8"
        desc["text"] = raw.decode("utf-8", "replace")
    return desc


def conn(peer: tuple[str, int] = ("127.0.0.1", 40000), *, sock: tuple[str, int] | None = ("127.0.0.1", 8080), tls: bool = True,
         tls_version: str | None = "TLSv1.3", cipher: str | None = "TLS_AES_128_GCM_SHA256", sni: str | None = None,
         address: tuple[str, int] | None = None, alpn: str | None = "h2", error: str | None = None, ts: float = 1794538800.0) -> dict[str, Any]:
    """애드온 _conn() 모양의 연결 사전."""
    out: dict[str, Any] = {"id": f"conn-{next(_IDS)}", "peername": list(peer), "sockname": list(sock) if sock else None, "transport": "tcp",
                           "tls": tls, "tls_established": tls and error is None, "tls_version": tls_version if tls else None,
                           "cipher": cipher if tls else None, "sni": sni, "alpn": alpn if tls else None, "timestamp_start": ts,
                           "timestamp_tls_setup": ts + 0.01 if tls else None, "timestamp_end": ts + 1.0, "error": error}
    if address is not None:
        out["address"] = list(address)
    return out


class FakeAddonClient:
    """애드온 흉내 클라이언트. client 는 starlette/fastapi TestClient 처럼 post(url, content=, headers=) 를 가진 객체."""

    def __init__(self, client: Any = None, *, url: str = "/api/flows", token: str | None = None, batch_size: int = 20,
                 session: str = "auto", gzip_over: int = GZIP_OVER, tool_version: str = FORWARDER_VERSION) -> None:
        self.client = client
        self.url = url
        self.token = token
        self.batch_size = max(1, int(batch_size))
        self.session = session
        self.gzip_over = int(gzip_over)
        self.tool_version = tool_version
        self.sent: list[dict[str, Any]] = []
        self.responses: list[Any] = []

    # ------------------------------------------------------------------ 이벤트 생성
    def _base(self, event: str, **extra: Any) -> dict[str, Any]:
        out: dict[str, Any] = {"schema": SCHEMA, "event": event, "session": self.session,
                               "source": {"tool": "mitmproxy", "version": self.tool_version}}
        out.update(extra)
        return out

    def response(self, url: str = "https://api.example.test/v1/me", *, method: str = "GET", status: int = 200, ts: float = 1794538800.0,
                 req_headers: Iterable[Iterable[str]] = (), resp_headers: Iterable[Iterable[str]] = (("content-type", "application/json"),),
                 req_body: dict[str, Any] | None = None, resp_body: dict[str, Any] | None = None, flow_id: str | None = None,
                 event: str = "response", error: str | None = None, websocket: dict[str, Any] | None = None,
                 client_tls: str | None = "TLSv1.3", http_version: str = "HTTP/2") -> dict[str, Any]:
        """HTTP 응답(또는 error) 이벤트. url 의 scheme·host·port·path·query 를 request 에 풀어 넣는다."""
        from urllib.parse import parse_qsl, urlsplit
        parts = urlsplit(url)
        scheme = parts.scheme or "https"
        host = parts.hostname or ""
        port = parts.port or (443 if scheme in ("https", "wss") else 80)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        tls = scheme in ("https", "wss")
        evt = self._base(event, flow_id=flow_id or f"flow-{next(_IDS)}", flow_type="http", live=True, timestamp_created=ts,
                         client=conn(tls=tls, tls_version=client_tls, sni=host if tls else None, ts=ts),
                         server=conn(("203.0.113.10", port), sock=None, tls=tls, sni=host if tls else None, address=(host, port), ts=ts))
        evt["request"] = {"method": method, "scheme": scheme, "host": host, "pretty_host": host, "host_header": None, "port": port,
                          "path": path, "url": url, "pretty_url": url, "http_version": http_version,
                          "headers": [list(h) for h in req_headers], "query": [[k, v] for k, v in parse_qsl(parts.query, keep_blank_values=True)],
                          "timestamp_start": ts, "timestamp_end": ts + 0.01, "body": req_body or {"present": False, "size": 0}}
        if event == "error":
            evt["response"] = None
            evt["error"] = {"msg": error or "connection reset", "timestamp": ts + 0.5}
        else:
            evt["response"] = {"status_code": status, "reason": "OK", "http_version": http_version, "headers": [list(h) for h in resp_headers],
                               "timestamp_start": ts + 0.1, "timestamp_end": ts + 0.2, "body": resp_body or {"present": False, "size": 0}}
            evt["error"] = None
        evt["websocket"] = websocket
        return evt

    def websocket_message(self, handshake: dict[str, Any], text: str, *, from_client: bool = True, binary: bool = False,
                          messages: int = 1) -> dict[str, Any]:
        """핸드셰이크 이벤트(response)와 같은 flow_id 의 websocket_message 이벤트."""
        import base64
        evt = json.loads(json.dumps(handshake))
        evt["event"] = "websocket_message"
        evt["websocket"] = {"messages": messages, "closed_by_client": None, "close_code": None, "close_reason": None, "timestamp_end": None}
        content = text.encode("utf-8")
        evt["websocket_message"] = {"from_client": from_client, "type": "BINARY" if binary else "TEXT", "timestamp": handshake["timestamp_created"] + 1,
                                    "size": len(content), "injected": False, "dropped": False,
                                    "text": base64.b64encode(content).decode() if binary else text,
                                    "encoding": "base64" if binary else "utf-8", "truncated": False}
        return evt

    def tls_failed(self, sni: str, *, msg: str | None = None, ts: float = 1794538800.0, port: int = 52000) -> dict[str, Any]:
        text = msg or f"The client does not trust the proxy's certificate for {sni}:443 (OpenSSL Error([('SSL routines', '', 'ssl/tls alert unknown ca')]))"
        return self._base("tls_failed_client", timestamp=ts, sni=sni, client=conn(("127.0.0.1", port), sni=sni, error=text, ts=ts),
                          server=conn(("203.0.113.12", 443), sock=None, sni=sni, address=(sni, 443), ts=ts),
                          error={"msg": text, "timestamp": ts})

    def tls_established(self, sni: str, *, version: str = "TLSv1.3", cipher: str = "TLS_AES_128_GCM_SHA256", ts: float = 1794538800.0
                        ) -> dict[str, Any]:
        return self._base("tls_established_client", timestamp=ts, client=conn(tls_version=version, cipher=cipher, sni=sni, ts=ts),
                          server=conn(("203.0.113.12", 443), sock=None, sni=sni, address=(sni, 443), ts=ts))

    def tcp_end(self, host: str, port: int, *, tls: bool = False, messages: int = 2, ts: float = 1794538800.0, error: str | None = None,
                flow_id: str | None = None) -> dict[str, Any]:
        evt = self._base("tcp_error" if error else "tcp_end", flow_id=flow_id or f"tcp-{next(_IDS)}", flow_type="tcp", timestamp=ts,
                         client=conn(tls=tls, ts=ts), server=conn(("203.0.113.16", port), sock=None, tls=tls, address=(host, port), ts=ts),
                         messages=messages, bytes_client=100 * messages, bytes_server=50 * messages)
        if error:
            evt["error"] = {"msg": error, "timestamp": ts}
        return evt

    @staticmethod
    def load_events(path: str | Path) -> list[dict[str, Any]]:
        """jsonl 파일의 이벤트 목록 (tests/fixtures/flows/events.jsonl 등)."""
        return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]

    # ------------------------------------------------------------------ 전송
    def batch_body(self, events: list[dict[str, Any]]) -> tuple[bytes, dict[str, str]]:
        """배치 본문과 헤더 (애드온 규칙: gzip > 8 KiB, Bearer 토큰, User-Agent)."""
        payload = json.dumps({"schema": SCHEMA, "events": events}, ensure_ascii=False, default=str).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": f"xraygun-mitm-forwarder/{self.tool_version}"}
        if len(payload) > self.gzip_over:
            payload = gzip.compress(payload)
            headers["Content-Encoding"] = "gzip"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return payload, headers

    def post(self, events: list[dict[str, Any]]) -> list[Any]:
        """batch_size 단위로 client.post(url, content=, headers=) 호출 → 응답 목록."""
        if self.client is None:
            raise RuntimeError("FakeAddonClient: client 없음 (TestClient 필요)")
        out: list[Any] = []
        for start in range(0, len(events), self.batch_size):
            chunk = events[start:start + self.batch_size]
            payload, headers = self.batch_body(chunk)
            self.sent.append({"events": chunk, "headers": dict(headers), "bytes": len(payload)})
            resp = self.client.post(self.url, content=payload, headers=headers)
            self.responses.append(resp)
            out.append(resp)
        return out

    async def send(self, service: Any, events: list[dict[str, Any]], *, session: str | None = None, source_ip: str = "127.0.0.1") -> list[Any]:
        """서버 없이 service.ingest(events) 로 batch_size 단위 전달 → IngestReport 목록."""
        reports: list[Any] = []
        for start in range(0, len(events), self.batch_size):
            chunk = events[start:start + self.batch_size]
            self.sent.append({"events": chunk, "headers": {}, "bytes": 0})
            reports.append(await service.ingest(chunk, session=session, source_ip=source_ip))
        return reports


__all__ = ["FakeAddonClient", "body", "conn", "SCHEMA", "FORWARDER_VERSION"]
