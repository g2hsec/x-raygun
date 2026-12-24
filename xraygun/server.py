"""REST + WebSocket API 및 웹 대시보드 서버 (FastAPI).

보안 경계: 인증 없는 로컬 도구이므로 브라우저의 교차 출처 요청과 DNS 재바인딩을 차단한다.
- 모든 HTTP·WS 요청의 Host 헤더를 검사한다 (HostGuardMiddleware, host_allowed): IP 주소, localhost(*.localhost), 서버 바인드
  이름·장비 호스트명(make_uvicorn_server 가 등록), create_app(allowed_hosts=...) 만 허용하고 그 밖은 400 (WS 는 핸드셰이크 거부).
  DNS 재바인딩 페이지는 Host 와 Origin 이 모두 공격자 도메인이라 동일 출처 검사만으로는 막히지 않는다.
- 상태 변경 POST 와 /ws 는 Origin 헤더가 있으면 요청의 Host(동일 출처) 또는 create_app(allowed_origins=...) 와
  일치해야 한다. 불일치 시 403 (WS 는 핸드셰이크 거부).
- Origin 헤더가 없는 요청(CLI·TUI 등 비브라우저 클라이언트)은 허용한다.
- 기본 바인드는 127.0.0.1 이며, 다른 주소에 바인드하면 네트워크 노출 경고를 엔진 로그에 남긴다.
- 모든 HTTP 응답(대시보드 index, /static, /evidence, API)에 보안 헤더를 붙인다 (SECURITY_HEADERS): 동일 출처 리소스만 허용하는
  Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer. 대시보드는 /static 의 스크립트·
  스타일시트만 로드하고 인라인 스크립트·스타일·이벤트 핸들러를 쓰지 않으므로 'unsafe-inline' 없이 동작한다.
- GET /evidence/<상대 경로> 는 target.evidence_dir 아래의 실제 파일만 제공한다 (경로 정규화 후 `..`·절대 경로·심볼릭 링크로
  밖을 가리키는 요청과 없는 파일은 404). 플러그인이 남긴 파일은 항목 페이로드의 files[{check, path, url}] 로 노출된다.
  확장자별 제공 정책(evidence_media_type): 이미지는 인라인, 텍스트 계열은 text/plain, 그 밖(HTML·JS·SVG·XML·PDF·미상)은
  application/octet-stream + 첨부(Content-Disposition: attachment). 후킹 스크립트 원문(/api/hooks/scripts/{name}/source)도 text/plain
  첨부로만 제공해 대상 앱이 남긴 파일이나 운영자 스크립트가 동일 출처 스크립트로 실행되지 않게 한다.
  증적은 연 시점 크기(fstat 1회)로 고정한 사본으로 제공한다 (open_evidence_snapshot, 8 MiB 이하는 메모리 사본, 더 크면
  BoundedFileResponse 가 그 크기까지만 전송): 기록 중인 후킹 jsonl 이 전송 중 늘어도 Content-Length 와 본문이 일치한다.
- POST /api/flows (프록시 애드온의 플로우 수신) 는 require_ingest_auth 가 지킨다: Origin 규칙, 루프백 피어만 허용
  (traffic.allow_remote_ingest 가 아니면), Bearer 토큰(traffic.ingest_token), Content-Length 필수(411), 선언·실제 본문 8 MiB 상한(413),
  gzip/deflate 해제 32 MiB 상한(413), 배치 500건 상한(413), 대기열 포화(429).

후킹(/api/hooks*)·트래픽(/api/flows*) 라우트는 엔진의 서비스(engine.hooks / engine.traffic)가 없으면 404 를 돌려준다. 라우트와
InProcessClient 가 같은 동작을 공유하도록 서비스 호출은 모듈 함수(hook_command, flow_session_action 등)로 두고, 거부는 ApiError
(status_code, detail, 추가 필드)로 일으킨다.
"""
from __future__ import annotations

import asyncio
import dataclasses
import hmac
import ipaddress
import json
import os
import re
import socket
import stat
import zlib
from contextlib import asynccontextmanager
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .checks import list_checks
from .config import bind_host, is_wildcard_host, url_host
from .engine import Engine, resolve_evidence_path
from .hooks.protocol import is_session_id      # 후킹 세션 id 형식(hk-YYYYmmdd-HHMMSS-pid[-n])의 단일 정의 (frida 미사용 모듈)
from .models import PINNED_KINDS, Status
from .report import enrich_snapshot, parse_iso, render_markdown

WEB_DIR = Path(str(resources.files("xraygun") / "web"))
DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
# 대시보드 CSP: 스크립트·스타일은 동일 출처 파일만, WebSocket 은 동일 출처(ws/wss), 플러그인·base·프레임 삽입 금지
CONTENT_SECURITY_POLICY = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                           "connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Content-Security-Policy", CONTENT_SECURITY_POLICY),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
)
LOCKED_DETAIL = "수동 판정 고정 항목 → 잠금 유지 (자동 결과로 교체하려면 unlock=true 지정)"
MANUAL_DETAIL = "수동 점검 항목 (자동 점검 없음)"
CROSS_ORIGIN_DETAIL = "교차 출처 요청 거부 (Origin 헤더가 서버 주소와 불일치)"
HOST_REJECTED_DETAIL = ("허용되지 않은 Host 헤더 → DNS 재바인딩 차단, IP 주소·localhost·서버 바인드 이름으로 접속 "
                        "(그 밖의 이름은 create_app(allowed_hosts) 등록)")
EVIDENCE_NOT_FOUND_DETAIL = "증적 파일 없음 (evidence_dir 아래의 기존 파일만 제공)"

# ---- 후킹·트래픽 (DESIGN §6.6 / §8.2 고정 detail 문구)
HOOKS_DISABLED_DETAIL = "후킹 서비스 비활성 (hooks.enabled: false)"
TRAFFIC_DISABLED_DETAIL = "트래픽 분석 비활성 (traffic.enabled: false)"
INGEST_REMOTE_DETAIL = "루프백 외 피어의 플로우 수신 거부 (traffic.allow_remote_ingest)"
INGEST_TOKEN_DETAIL = "플로우 수신 토큰 불일치 (traffic.ingest_token)"
INGEST_LENGTH_DETAIL = "Content-Length 필요 (청크 전송 미지원)"
INGEST_TOO_LARGE_DETAIL = "요청 본문 상한 초과 (8 MiB / 500건) → xraygun_batch_size 축소"
INGEST_DECOMPRESS_DETAIL = "압축 해제 상한 초과 (32 MiB)"
INGEST_QUEUE_FULL_DETAIL = "수집 대기열 포화 → 애드온 배치 간격 증가"
INGEST_BAD_ENCODING_DETAIL = "압축 본문 해석 실패 (Content-Encoding: gzip|deflate 만 지원)"
INGEST_BAD_JSON_DETAIL = "플로우 본문 JSON 해석 실패 → xraygun.flow/1 이벤트 또는 {\"schema\", \"events\": [...]} 배치 필요"
INGEST_NONE_ACCEPTED_DETAIL = "수락된 플로우 이벤트 없음 → rejected 사유 확인"
IMPORT_SCOPE_DETAIL = "가져오기 경로 허용 범위 밖 → traffic.import_dirs·프로젝트·증적 디렉터리만 허용"
PIN_LIMIT_PREFIX = "지정 증적 상한 초과"
FLOW_EVENT_SCHEMA = "xraygun.flow/1"
INGEST_MAX_BODY = 8 * 1024 * 1024              # POST /api/flows 선언·실제 본문 상한 (바이트)
INGEST_MAX_DECOMPRESSED = 32 * 1024 * 1024     # gzip/deflate 해제 후 상한 (바이트)
INGEST_MAX_EVENTS = 500                        # 배치 1건당 이벤트 상한
DECOMPRESS_CHUNK = 1024 * 1024                 # 압축 해제 단위 (상한 초과를 조기에 감지)
HOOK_EVENTS_LIMIT = 1000                       # GET /api/hooks/events limit 상한
FLOWS_LIMIT = 500                              # GET /api/flows limit 상한
HOOK_ACTIONS: tuple[str, ...] = ("attach", "detach", "restart", "import", "probe", "load", "unload", "post")
HOOK_SCRIPT_ACTIONS: tuple[str, ...] = ("load", "unload", "post")
HOOK_MODES: tuple[str, ...] = ("attach", "spawn")   # POST /api/hooks/attach·restart 의 mode (null = 설정값)
HOOK_EVENTS_WINDOW = 4                         # since=0 최신 조회·항목 필터 조회의 탐색 창 배수 (limit × 4 부터 4배씩 확장)
FLOW_REF_RX = re.compile(r"^f-[0-9a-f]{1,64}$")  # 플로우 id (flows.model.flow_id_for: 'f-' + sha1 앞 12자)
FLOW_SESSION_ACTIONS: tuple[str, ...] = ("start", "stop", "update", "mark", "resume")
RESUME_ID_REQUIRED = "resume 은 id 필요 → xraygun flows session status 로 종료 세션 id 확인 후 xraygun flows session resume ID"
FLOW_BODY_MODES: tuple[str, ...] = ("preview", "full")
# 증적 파일 제공 정책 (§6.6): 이미지 인라인, 텍스트 계열 text/plain 인라인, 그 밖은 octet-stream 첨부
EVIDENCE_IMAGE_EXTENSIONS: dict[str, str] = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
                                             ".webp": "image/webp"}
EVIDENCE_TEXT_EXTENSIONS: tuple[str, ...] = (".txt", ".log", ".jsonl", ".json", ".md", ".csv")
# 증적 사본 제공: 연 시점 크기(fstat 1회)까지만 보냄 → 기록 중인 후킹 jsonl 의 늘어난 부분은 다음 요청에 포함
EVIDENCE_MEMORY_MAX = 8 * 1024 * 1024          # 이 크기 이하 증적은 연 시점 크기만큼 한 번에 읽은 사본으로 응답
EVIDENCE_STREAM_CHUNK = 256 * 1024             # 더 큰 증적은 연 파일에서 연 시점 크기까지만 이 단위로 전송
EVIDENCE_SHRUNK_ERROR = "증적 파일 전송 중 크기 감소 (제자리 절단) → 전송 중단, 다시 요청"


class StatusBody(BaseModel):
    status: str | None = None
    note: str | None = None
    by: str = "dashboard"


class HookAttachBody(BaseModel):
    mode: str | None = None          # attach | spawn | null(설정값)


class ScriptLoadBody(BaseModel):
    params: dict[str, Any] = {}


class ScriptPostBody(BaseModel):
    message: dict[str, Any]


class HookImportBody(BaseModel):
    session: str


@dataclasses.dataclass
class FlowIngestBody:
    """POST /api/flows 본문 (수동 해석: 크기·압축 상한을 먼저 적용하므로 pydantic 을 쓰지 않는다)."""

    schema: str | None
    events: list[Any]
    batch: bool                      # {"schema", "events": [...]} 배치 형식인지 (아니면 단일 이벤트)


class FlowSessionBody(BaseModel):
    action: str
    id: str | None = None
    name: str | None = None
    ca_trust: str | None = None
    tls_floor_lowered: bool | None = None
    transport: str | None = None
    tweaks: list[str] | None = None
    notes: str | None = None
    marker: dict[str, Any] | None = None
    ca_hash: str | None = None            # CLI --ca-trust auto 가 기기에서 확인한 CA 해시·지문 (선택)
    ca_fingerprint: str | None = None
    proxy_reachable: bool | None = None
    retag: bool | None = None             # update + ca_trust: 다른 CA 신뢰 상태에서 수락된 플로우도 새 값으로 재지정 (D2, CLI --retag)


class FlowImportBody(BaseModel):
    path: str
    kind: str | None = None
    session: str | None = None
    responses: str | None = None
    force: bool | None = None             # 같은 내용(sha256 일치)을 이미 가져온 파일도 다시 가져오기 (D9 건너뜀 해제, CLI --force)


class PinBody(BaseModel):
    action: str = "pin"              # pin | unpin
    kind: str                        # flow | hook
    ref: str                         # 플로우 id 또는 <세션>:<seq>
    note: str | None = None


# pydantic 요청 검증 오류 종류 → 기대 형식 (RequestValidationError 를 한 줄 한국어 detail 로 바꿀 때 사용)
VALIDATION_EXPECT_KO: dict[str, str] = {
    "int_parsing": "정수 필요", "int_type": "정수 필요", "int_from_float": "정수 필요",
    "float_parsing": "실수 필요", "float_type": "실수 필요",
    "bool_parsing": "true 또는 false 필요", "bool_type": "true 또는 false 필요",
    "string_type": "문자열 필요", "string_too_long": "문자열 길이 초과", "string_pattern_mismatch": "문자열 형식 불일치",
    "list_type": "목록 필요", "dict_type": "객체 필요", "model_type": "객체 필요", "model_attributes_type": "객체 필요",
    "enum": "허용되지 않는 값", "literal_error": "허용되지 않는 값",
}
VALIDATION_ISSUE_LIMIT = 3                 # detail 한 줄에 넣는 오류 수 (나머지는 '외 N건', issues 에는 전부)


def _validation_location(loc: Any) -> str:
    """pydantic loc 튜플 → 'query limit' / 'action' / 'marker.kind' (본문 필드는 접두 없이, 그 밖은 위치 이름을 앞에)."""
    parts = [str(p) for p in (loc if isinstance(loc, (list, tuple)) else [loc]) if p is not None and str(p) != ""]
    if not parts:
        return "본문"
    head, rest = parts[0], parts[1:]
    if head == "body":
        return ".".join(rest) if rest else "본문"
    return f"{head} {'.'.join(rest)}".strip()


def validation_error_detail(errors: Iterable[Any]) -> tuple[str, list[dict[str, Any]]]:
    """RequestValidationError.errors() → (한 줄 한국어 detail, issues[{loc, type, message}]).

    pydantic 의 영문 msg 대신 위치와 기대 형식을 적는다: '요청 인자 형식 오류: query limit → 정수 필요', '필수 필드 누락: action',
    '본문 JSON 해석 실패'. 모르는 오류 종류는 '요청 인자 오류: {위치} → {pydantic msg}' 로 남긴다."""
    issues: list[dict[str, Any]] = []
    for err in errors:
        if not isinstance(err, dict):
            continue
        kind = str(err.get("type") or "")
        where = _validation_location(err.get("loc"))
        if kind == "json_invalid":
            where, line = "본문", "본문 JSON 해석 실패"          # loc 는 ('body', 오프셋): 위치 숫자는 쓸모없다
        elif kind == "missing":
            line = f"필수 필드 누락: {where}"
        elif kind in VALIDATION_EXPECT_KO:
            line = f"요청 인자 형식 오류: {where} → {VALIDATION_EXPECT_KO[kind]}"
        else:
            line = f"요청 인자 오류: {where} → {str(err.get('msg') or kind or '형식 불일치')}"
        issues.append({"loc": where, "type": kind, "message": line})
    if not issues:
        return "요청 인자 형식 오류", []
    detail = "; ".join(i["message"] for i in issues[:VALIDATION_ISSUE_LIMIT])
    if len(issues) > VALIDATION_ISSUE_LIMIT:
        detail += f" 외 {len(issues) - VALIDATION_ISSUE_LIMIT}건"
    return detail, issues


class ApiError(Exception):
    """라우트·InProcessClient 가 공유하는 API 거부: HTTP 상태 코드, detail 문구, 응답에 덧붙일 필드(422 의 issues 등)."""

    def __init__(self, status_code: int, detail: str, **extra: Any) -> None:
        super().__init__(detail)
        self.status_code = int(status_code)
        self.detail = str(detail)
        self.extra = dict(extra)

    def payload(self) -> dict[str, Any]:
        return {"detail": self.detail, **self.extra}


def _authority(netloc: str, scheme: str) -> tuple[str, int] | None:
    """host[:port] 문자열을 (host, port) 로 정규화. 포트 생략 시 스킴 기본 포트."""
    if not netloc:
        return None
    try:
        parts = urlsplit(f"//{netloc}")
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if not host:
        return None
    return host.lower(), port or DEFAULT_PORTS.get(scheme, 80)


def origin_allowed(origin: str | None, host_header: str | None, scheme: str,
                   allowed: Iterable[str] = ()) -> bool:
    """브라우저 Origin 검사: 헤더 없음(비브라우저) → 허용, 'null'·비정상 → 거부, 요청 Host 와 동일 출처이거나 허용 목록 → 허용."""
    if origin is None:
        return True
    o = origin.strip()
    if not o or o.lower() == "null":
        return False
    if o.lower().rstrip("/") in {a.strip().lower().rstrip("/") for a in allowed if a}:
        return True
    parsed = urlsplit(o)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    request_scheme = "https" if scheme in ("https", "wss") else "http"
    origin_auth = _authority(parsed.netloc, parsed.scheme)
    return origin_auth is not None and origin_auth == _authority(host_header or "", request_scheme)


def _host_name(value: str) -> str:
    """허용 목록·Host 헤더 값 → 비교용 호스트 이름 (소문자, 포트·대괄호·끝 점 제거). 해석 불가는 빈 문자열."""
    text = str(value or "").strip()
    auth = _authority(text, "http")
    name = auth[0] if auth is not None else ""
    return name.rstrip(".")


def host_allowed(host_header: str | None, allowed: Iterable[str] = ()) -> bool:
    """DNS 재바인딩 차단용 Host 검사. 허용: Host 헤더 없음(HTTP/1.0 비브라우저 요청), IP 주소(재바인딩은 DNS 이름에만 성립),
    localhost·*.localhost(브라우저가 루프백으로 고정), allowed 목록의 이름(서버 바인드 이름·장비 호스트명·운영자 지정). 그 밖은 거부."""
    if host_header is None or not host_header.strip():
        return True
    name = _host_name(host_header)
    if not name:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    if name == "localhost" or name.endswith(".localhost"):
        return True
    return name in {_host_name(a) for a in allowed if a}


def bind_host_names(host: str) -> set[str]:
    """서버 바인드 주소에서 허용할 Host 이름: DNS 이름이면 그 이름, 루프백 외 바인드(0.0.0.0·::·LAN 주소·이름)면 장비 호스트명.
    IP 주소는 host_allowed 가 항상 허용하므로 따로 담지 않는다."""
    names: set[str] = set()
    text = bind_host(host)
    try:
        ipaddress.ip_address(text)
    except ValueError:
        if text and text.lower() != "localhost":
            names.add(_host_name(text))
    if not is_loopback_host(text) or is_wildcard_host(text):
        try:
            hostname = socket.gethostname()
        except OSError:
            hostname = ""
        if hostname:
            names.add(_host_name(hostname))
    names.discard("")
    return names


def _scope_header(scope: dict[str, Any], name: bytes) -> str | None:
    for key, value in scope.get("headers") or []:
        if key.lower() == name:
            return value.decode("latin-1")
    return None


class HostGuardMiddleware:
    """모든 HTTP·WebSocket 요청의 Host 헤더를 host_allowed 로 검사하는 순수 ASGI 미들웨어 (DNS 재바인딩 차단).

    allowed 는 create_app 이 app.state.allowed_hosts 로 공유하는 집합이라 make_uvicorn_server 가 바인드 이름을 나중에 더할 수 있다.
    거부: HTTP 400 {"detail": HOST_REJECTED_DETAIL}, WebSocket 은 accept 전 close(1008).
    """

    def __init__(self, app, allowed: set[str]):
        self.app = app
        self.allowed = allowed

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket") or host_allowed(_scope_header(scope, b"host"), self.allowed):
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008, "reason": "host not allowed"})
            return
        await JSONResponse(status_code=400, content={"detail": HOST_REJECTED_DETAIL})(scope, receive, send)


class SecurityHeadersMiddleware:
    """모든 HTTP 응답에 보안 헤더를 추가하는 순수 ASGI 미들웨어 (WebSocket 스코프는 그대로 통과).

    응답이 이미 같은 이름의 헤더를 가지면 덮어쓰지 않는다. StaticFiles 마운트와 FileResponse 를 포함해 앱 전체를 감싼다.
    """

    def __init__(self, app, headers: Iterable[tuple[str, str]] = SECURITY_HEADERS):
        self.app = app
        self._headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers]

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                present = {k.lower() for k, _ in headers}
                headers.extend(h for h in self._headers if h[0] not in present)
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def is_loopback_host(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if h in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def evidence_media_type(path: str) -> tuple[str, bool]:
    """증적 파일 제공 정책 → (media_type, inline). 이미지 확장자는 인라인 image/*, 텍스트 계열은 text/plain 인라인, 그 밖
    (.html/.js/.svg/.xml/.pdf/확장자 없음/미상)은 application/octet-stream 첨부."""
    ext = PurePosixPath(str(path).replace("\\", "/")).suffix.lower()
    if ext in EVIDENCE_IMAGE_EXTENSIONS:
        return EVIDENCE_IMAGE_EXTENSIONS[ext], True
    if ext in EVIDENCE_TEXT_EXTENSIONS:
        return "text/plain; charset=utf-8", True
    return "application/octet-stream", False


def open_evidence_snapshot(path: str | Path, *, memory_max: int | None = None) -> tuple[int, bytes | None, Any]:
    """증적 파일을 열고 열린 파일의 fstat 1회로 제공 크기를 고정 → (size, data, fileobj).

    size 가 memory_max(기본 EVIDENCE_MEMORY_MAX) 이하면 그 크기까지 읽은 사본 data 를 돌려주고 파일을 닫음 (fileobj None,
    size = len(data)). 더 크면 열린 파일 fileobj 를 돌려줌 (data None, 닫기는 BoundedFileResponse 담당).
    후킹 jsonl 처럼 기록 중인 파일도 연 시점 크기까지만 제공하므로 Content-Length 와 본문이 항상 일치 (stat 뒤 파일 끝까지 읽는
    FileResponse 는 그 사이 덧붙은 기록 때문에 'Response content longer than Content-Length' 로 연결이 끊겼음). 원자적 교체
    (os.replace) 는 이미 연 파일(inode)에 영향 없음. 일반 파일이 아니면 OSError (라우트는 404)."""
    limit = EVIDENCE_MEMORY_MAX if memory_max is None else int(memory_max)
    f = open(path, "rb")
    try:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"not a regular file: {path}")
        size = int(st.st_size)
        if size <= limit:
            data = f.read(size)                     # 연 시점 크기까지만 (그 뒤에 덧붙은 바이트는 읽지 않음)
            f.close()
            return len(data), data, None
        return size, None, f
    except BaseException:
        f.close()
        raise


class BoundedFileResponse(Response):
    """열린 파일을 정해진 바이트 수(open_evidence_snapshot 의 fstat 크기)까지만 보내는 응답.

    Content-Length 는 그 크기로 고정하고 전송량도 같음 (전송 중 파일이 늘어도 늘어난 부분은 보내지 않음). 전송 중 파일이 줄어
    크기를 채우지 못하면(제자리 절단, xraygun 기록기는 덧붙이기·원자적 교체만 사용) 짧은 본문을 완전한 응답처럼 끝내지 않고 연결
    중단. Range 요청은 지원하지 않음 (항상 200 전체 사본). 파일은 전송이 끝나거나 실패·취소되면 닫음."""

    chunk_size = EVIDENCE_STREAM_CHUNK

    def __init__(self, fileobj: Any, size: int, *, media_type: str | None = None,
                 headers: dict[str, str] | None = None) -> None:
        self.status_code = 200
        if media_type is not None:
            self.media_type = media_type
        self.background = None
        self.fileobj = fileobj
        self.size = max(0, int(size))
        self.init_headers(headers)                  # body 없음 → content-length 는 고정 크기로 직접 설정
        self.headers["content-length"] = str(self.size)

    async def __call__(self, scope, receive, send) -> None:
        import anyio

        try:
            await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
            if str(scope.get("method", "GET")).upper() == "HEAD" or self.size == 0:
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return
            remaining = self.size
            while remaining > 0:
                chunk = await anyio.to_thread.run_sync(self.fileobj.read, min(self.chunk_size, remaining))
                if not chunk:
                    raise RuntimeError(EVIDENCE_SHRUNK_ERROR)
                remaining -= len(chunk)
                await send({"type": "http.response.body", "body": chunk, "more_body": remaining > 0})
        finally:
            self.fileobj.close()


def attachment_disposition(filename: str) -> str:
    """Content-Disposition: attachment 값. ASCII 외 문자는 filename* (RFC 5987) 로 함께 싣는다."""
    name = str(filename).replace("\\", "/").rsplit("/", 1)[-1] or "file"
    ascii_name = "".join(ch if 32 <= ord(ch) < 127 and ch not in '"\\' else "_" for ch in name)
    if ascii_name == name:
        return f'attachment; filename="{ascii_name}"'
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{quote(name)}'


# ---------------------------------------------------------------------------- 서비스 호출 공통부 (라우트·InProcessClient 공유)

def _as_dict(obj: Any) -> Any:
    """서비스 결과를 JSON 직렬화 가능한 사전으로. to_dict() > dataclass > 사전 > 그대로."""
    if obj is None:
        return None
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)
    if isinstance(obj, dict):
        return dict(obj)
    return obj


def _error_text(exc: BaseException) -> str:
    detail = getattr(exc, "detail", None)
    if isinstance(detail, str) and detail:
        return detail
    if exc.args and isinstance(exc.args[0], str):
        return exc.args[0]
    return str(exc)


def service_error(exc: BaseException) -> ApiError:
    """서비스 예외 → ApiError. status_code 속성(HookCommandError·FlowServiceError)이 있으면 그대로, 없으면 종류·문구로 판정:
    KeyError·파일 없음 → 404, 세션 충돌 문구 → 409, 그 밖의 ValueError → 400, 알 수 없는 예외 → 500."""
    detail = _error_text(exc)
    extra: dict[str, Any] = {}
    issues = getattr(exc, "issues", None)
    if issues:
        extra["issues"] = [_as_dict(i) for i in issues]
    status = getattr(exc, "status_code", None)
    if isinstance(status, int) and 400 <= status < 600:
        return ApiError(status, detail, **extra)
    if isinstance(exc, (KeyError, FileNotFoundError)):
        return ApiError(404, detail, **extra)
    if isinstance(exc, ValueError):
        if detail.startswith("진행 중인 캡처 세션") or detail.startswith("캡처 세션 id 중복"):
            return ApiError(409, detail, **extra)
        if detail.startswith(("알 수 없는 캡처 세션", "알 수 없는 스크립트", "복원할 후킹 세션 없음", "알 수 없는 증적 참조", "알 수 없는 항목")):
            return ApiError(404, detail, **extra)
        return ApiError(400, detail, **extra)
    return ApiError(500, f"서비스 오류: {type(exc).__name__}: {detail}", **extra)


def hooks_service(engine: Engine) -> Any:
    svc = getattr(engine, "hooks", None)
    if svc is None or getattr(svc, "enabled", True) is False:
        raise ApiError(404, HOOKS_DISABLED_DETAIL)
    return svc


def traffic_service(engine: Engine) -> Any:
    svc = getattr(engine, "traffic", None)
    if svc is None or getattr(svc, "enabled", True) is False:
        raise ApiError(404, TRAFFIC_DISABLED_DETAIL)
    return svc


def hooks_status(engine: Engine) -> dict[str, Any]:
    """GET /api/hooks: status() + scripts (상태 사전이 scripts 를 이미 담고 있어도 최신 카탈로그로 채운다)."""
    svc = hooks_service(engine)
    data = dict(svc.status() or {})
    data["scripts"] = list(svc.scripts())
    return data


def hooks_scripts(engine: Engine) -> list[dict[str, Any]]:
    return [dict(s) for s in hooks_service(engine).scripts()]


def _event_field(event: Any, key: str) -> Any:
    return event.get(key) if isinstance(event, dict) else getattr(event, key, None)


def _event_seq(event: Any) -> int:
    try:
        return int(_event_field(event, "seq") or 0)
    except (TypeError, ValueError):
        return 0


def _spec_script_refs(spec: Any, platform: str) -> list[str]:
    """hook.* 스펙이 가리키는 스크립트 참조 (scripts 목록·script 문자열; hook.probe 는 기본 hook_detection_probe_<플랫폼>)."""
    params = getattr(spec, "params", None) or {}
    refs: list[str] = []
    for key in ("scripts", "script"):
        value = params.get(key)
        if isinstance(value, str) and value.strip():
            refs.append(value.strip())
        elif isinstance(value, list):
            refs.extend(str(v).strip() for v in value if str(v).strip())
    if not refs and getattr(spec, "name", "") == "hook.probe":
        refs.append(f"hook_detection_probe_{platform}")
    return refs


def hook_scripts_for_item(engine: Engine, svc: Any, item_id: str) -> set[str]:
    """항목에 연결된 후킹 스크립트 이름: 머리말 items 에 항목을 둔 스크립트 + 항목의 hook.* 스펙 참조(svc.resolve_scripts 로 해석,
    해석 실패 참조는 builtin: 접두사를 뗀 이름) + 마지막 hook.* 결과의 data.scripts."""
    names: set[str] = set()
    for entry in svc.scripts() or []:
        if isinstance(entry, dict) and item_id in (entry.get("items") or []):
            names.add(str(entry.get("name")))
    item = engine.items.get(item_id)
    platform = str(getattr(engine.target, "platform", "") or "")
    resolve = getattr(svc, "resolve_scripts", None)
    for spec in (item.checks if item is not None else []):
        if not str(spec.name).startswith("hook."):
            continue
        for ref in _spec_script_refs(spec, platform):
            resolved: list[str] = []
            if callable(resolve):
                try:
                    resolved = [str(n) for n in resolve([ref], platform)]
                except Exception:  # noqa: BLE001 - 알 수 없는·제외된 참조는 이름 그대로 사용
                    resolved = []
            names.update(resolved or [ref.split(":", 1)[1] if ref.startswith("builtin:") else ref])
    state = engine.states.get(item_id)
    for name, result in ((state.results if state is not None else None) or {}).items():
        data = result.get("data") if isinstance(result, dict) and str(name).startswith("hook.") else None
        if isinstance(data, dict) and isinstance(data.get("scripts"), list):
            names.update(str(s) for s in data["scripts"])
    return names


def _hook_last_seq(svc: Any) -> int | None:
    """서비스 버퍼의 마지막 seq (HookService.buffers.last_seq). 없으면 None → 전체 조회로 대체."""
    value = getattr(getattr(svc, "buffers", None), "last_seq", None)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def select_hook_events(svc: Any, scripts: list[str] | None, since_seq: int, *, kinds: tuple[str, ...] | None,
                       items: tuple[str, ...] | None, size: int, keep: Any = None) -> list[Any]:
    """since_seq > 0: since 이후 오름차순 앞쪽 size 건 (증분 조회·이어 읽기). since_seq == 0: 가장 최근 size 건을 오름차순으로
    (대시보드·TUI 시드와 hooks events 기본 조회). keep 은 추가 조건(항목 연결 스크립트 필터)으로, 걸러진 뒤에 size 건을 채운다.
    최신 조회는 버퍼의 마지막 seq 기준 창(limit × 4, 4배씩 확장)만 복사해 전체 버퍼를 매번 복사하지 않는다."""
    def passes(e: Any) -> bool:
        return keep is None or bool(keep(e))

    def fetch(start: int, limit: int) -> list[Any]:
        return sorted(svc.events(scripts, start, kinds=kinds, items=items, limit=limit), key=_event_seq)

    if since_seq > 0:
        return [e for e in fetch(since_seq, size if keep is None else 10 ** 9) if passes(e)][:size]
    top = _hook_last_seq(svc)
    if top is None:
        return [e for e in fetch(0, 10 ** 9) if passes(e)][-size:]
    window = size * HOOK_EVENTS_WINDOW
    while True:
        start = max(0, top - window)
        found = [e for e in fetch(start, 10 ** 9) if passes(e)]
        if len(found) >= size or start == 0:
            return found[-size:]
        window *= HOOK_EVENTS_WINDOW


def hook_events(engine: Engine, script: str | None = None, item: str | None = None, kind: str | None = None, since: int = 0,
                limit: int = 200) -> dict[str, Any]:
    """GET /api/hooks/events → {"events": [...], "last_seq": n} (seq 오름차순, limit 1..1000).

    since=0 이면 가장 최근 limit 건, since>0 이면 그 이후 limit 건. item 만 지정하면(script 없음) 항목을 명시한 이벤트와 항목에 연결된
    스크립트(hook_scripts_for_item)의 항목 미지정 이벤트만 담는다 (연결되지 않은 스크립트의 시작·진행·로그 이벤트 제외)."""
    svc = hooks_service(engine)
    since_seq = max(0, int(since or 0))
    size = max(1, min(int(limit or 200), HOOK_EVENTS_LIMIT))
    keep = None
    items = (item,) if item else None
    if item and not script:
        bound = hook_scripts_for_item(engine, svc, item)
        items = None                                    # 항목 조건은 아래 keep 으로 직접 판정 (버퍼의 항목 필터 의미에 기대지 않음)

        def keep(e: Any) -> bool:
            named_items = _event_field(e, "items") or []
            named_item = _event_field(e, "item")
            if item in named_items or named_item == item:
                return True
            return not named_items and not named_item and str(_event_field(e, "script")) in bound
    events = select_hook_events(svc, [script] if script else None, since_seq, kinds=(kind,) if kind else None,
                                items=items, size=size, keep=keep)
    rows = [_as_dict(e) for e in events]
    seqs = [int(r.get("seq") or 0) for r in rows if isinstance(r, dict)]
    return {"events": rows, "last_seq": max(seqs) if seqs else since_seq}


def script_ref_checked(name: str) -> str:
    """REST 스크립트 참조 검사: 경로형 참조(custom/FILE.js 등)는 프로젝트 기준 상대 경로만 허용 (절대 경로·드라이브·'..' 거부, 400).
    이름·builtin: 참조는 그대로 둔다. 반환: 공백을 정리한 참조."""
    text = str(name or "").strip()
    if "/" in text or "\\" in text or text.lower().endswith(".js"):
        posix = text.replace("\\", "/")
        parts = posix.split("/")
        if (posix.startswith("/") or re.match(r"^[A-Za-z]:", posix) or "\x00" in text
                or any(p in ("..", "") for p in parts)):
            raise ApiError(400, f"스크립트 참조 경로 허용 범위 밖: {text} → 프로젝트 기준 상대 경로(custom/FILE.js)만 허용")
    return text


def _catalogue_entry(entries: Iterable[dict[str, Any]], ref: str) -> dict[str, Any] | None:
    """카탈로그 원소 찾기: 이름 일치 → 경로형 참조(custom/FILE.js)는 path 끝 구간 일치 (디스크의 다른 파일은 읽지 않는다)."""
    rows = [e for e in entries if isinstance(e, dict)]
    entry = next((e for e in rows if e.get("name") == ref), None)
    if entry is not None or not ("/" in ref or "\\" in ref or ref.lower().endswith(".js")):
        return entry
    suffix = "/" + ref.replace("\\", "/").lstrip("./")
    return next((e for e in rows if str(e.get("path") or "").replace("\\", "/").endswith(suffix)), None)


def builtin_platform_mismatch(svc: Any, ref: str) -> str | None:
    """ref 가 다른 플랫폼 전용 내장 스크립트 이름이면 HookService._find_runtime 의 409 문구(U20)와 같은 문장, 아니면 None.

    현재 플랫폼 카탈로그(svc.scripts())에 없는 이름을 404 로 답하기 전에 전체 내장 카탈로그를 본다 (예: Android 대상에서
    storage_writes_ios). 경로형 참조·플랫폼을 모르는 서비스·카탈로그 읽기 실패는 None."""
    platform = str(getattr(svc, "platform", "") or "")
    if not platform or "/" in ref or "\\" in ref:
        return None
    try:
        from .hooks.scripts import builtin_catalog
    except ImportError:
        return None
    bare = ref[len("builtin:"):] if ref.startswith("builtin:") else ref
    names = {bare, f"{bare}_android", f"{bare}_ios"}
    cache = getattr(svc, "_scan_cache", None)
    try:
        metas = builtin_catalog(cache=cache if isinstance(cache, dict) else None)
    except Exception:  # noqa: BLE001 - 카탈로그 읽기 실패는 안내 생략 (404 그대로)
        return None
    found: list[str] = []                        # 이름이 맞는 내장 스크립트들의 플랫폼 (접미사 보완: 한쪽 플랫폼 판이라도 맞으면 불일치 아님)
    for meta in metas:
        if getattr(meta, "name", None) in names:
            platforms = [str(p) for p in (getattr(meta, "platforms", None) or [])]
            if not platforms or platform in platforms:
                return None
            found += [p for p in platforms if p not in found]
    if found:
        return f"플랫폼 불일치: {ref} ({', '.join(found)} 전용, 대상 {platform})"
    return None


def hook_script_source(engine: Engine, name: str) -> tuple[str, str]:
    """GET /api/hooks/scripts/{name}/source → (이름, 원문). 카탈로그의 ScriptMeta.source 가 있으면 그것, 없으면 path 를 읽는다.
    name 은 스크립트 이름 또는 카탈로그 스크립트의 경로형 참조(custom/FILE.js)."""
    svc = hooks_service(engine)
    ref = script_ref_checked(name)
    entry = _catalogue_entry(svc.scripts(), ref)
    if entry is None:
        mismatch = builtin_platform_mismatch(svc, ref)
        if mismatch:
            raise ApiError(409, mismatch)              # hooks load 와 같은 답 (다른 플랫폼 전용 내장 스크립트)
        raise ApiError(404, f"알 수 없는 스크립트: {ref}")
    name = str(entry.get("name") or ref)
    catalogue = getattr(svc, "catalogue", None)
    meta = catalogue.get(name) if isinstance(catalogue, dict) else None
    source = getattr(meta, "source", None) if meta is not None else None
    if not source and isinstance(entry.get("source"), str):
        source = entry["source"]
    if not source:
        path = str(entry.get("path") or "")
        try:
            source = Path(path).read_text(encoding="utf-8-sig") if path else ""
        except (OSError, ValueError):
            source = ""
    if not source:
        raise ApiError(404, f"알 수 없는 스크립트: {name}")
    return str(entry.get("name") or name), source


async def hook_command(engine: Engine, action: str, name: str | None = None, body: dict[str, Any] | None = None) -> dict[str, Any]:
    """후킹 서비스 명령 (attach|detach|restart|import|probe|load|unload|post). 서비스 거부는 ApiError (409/404/422 문구 그대로).

    입력 검사(400): mode 는 attach|spawn|null, import 의 session 은 후킹 세션 id 형식(hk-YYYYmmdd-HHMMSS-pid)만 (경로 구분자·상대
    경로가 섞인 값으로 evidence_dir 밖 디렉터리를 읽지 않도록), 스크립트 참조의 경로형은 프로젝트 기준 상대 경로만."""
    svc = hooks_service(engine)
    body = dict(body or {})
    if action not in HOOK_ACTIONS:
        raise ApiError(400, f"알 수 없는 action: {action}")
    if action in HOOK_SCRIPT_ACTIONS and not name:
        raise ApiError(400, f"스크립트 이름 필요 ({action})")
    if action in HOOK_SCRIPT_ACTIONS:
        name = script_ref_checked(str(name))
    try:
        if action in ("attach", "restart"):
            mode = body.get("mode") or None
            if mode is not None and mode not in HOOK_MODES:
                raise ApiError(400, f"mode 는 attach 또는 spawn (현재 값: {mode!r})")
            result = await svc.command(action, mode=mode)
        elif action == "detach":
            result = await svc.command("detach")
        elif action == "import":
            session = str(body.get("session") or "").strip()
            if not session:
                raise ApiError(400, "복원할 후킹 세션 id 필요 (hk-…)")
            if not is_session_id(session):
                raise ApiError(400, f"후킹 세션 id 형식 오류: {session} (hk-YYYYmmdd-HHMMSS-pid)")
            result = await svc.command("import", session=session)
        elif action == "probe":
            result = await svc.command("probe")
        elif action == "load":
            params = body.get("params")
            result = await svc.command("load", script=name, params=dict(params) if isinstance(params, dict) else None)
        elif action == "unload":
            result = await svc.command("unload", script=name)
        else:
            message = body.get("message")
            if not isinstance(message, dict):
                raise ApiError(400, "post 는 message 매핑 필요")
            await svc.command("post", script=name, params=dict(message))
            return {"ok": True}
    except ApiError:
        raise
    except Exception as e:  # noqa: BLE001 - 서비스 거부 사유를 상태 코드로 변환
        raise service_error(e) from e
    return _as_dict(result) if result is not None else {"ok": True}


def _as_epoch(value: Any) -> Any:
    """since/until 질의: epoch 초(숫자·숫자 문자열)는 float, ISO 8601 은 epoch 초로 변환(flows.model.parse_iso 와 같은 규칙: 3.10 에서도
    7·9자리 소수 초·±HHMM·기본형 허용, PK-03), 그 밖은 그대로 (저장소가 400 `since 값 형식 오류` 로 거부)."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    ts = parse_iso(text)
    return ts if ts is not None else text


def flows_query(engine: Engine, **filters: Any) -> dict[str, Any]:
    """GET /api/flows → {"total", "flows"}. limit ≤ 500, since/until 은 ISO 또는 epoch."""
    svc = traffic_service(engine)
    kwargs = {k: v for k, v in filters.items() if v is not None and v != ""}
    for key in ("since", "until"):
        if key in kwargs:
            kwargs[key] = _as_epoch(kwargs[key])
    kwargs["limit"] = max(0, min(int(kwargs.get("limit") or 200), FLOWS_LIMIT))
    kwargs["offset"] = max(0, int(kwargs.get("offset") or 0))
    try:
        total, rows = svc.query(**kwargs)
    except (TypeError, ValueError) as e:
        raise ApiError(400, f"플로우 질의 인자 오류: {_error_text(e)}") from e
    return {"total": int(total), "flows": [_as_dict(r) for r in rows]}


def flow_detail(engine: Engine, flow_id: str, body: str = "preview") -> dict[str, Any]:
    svc = traffic_service(engine)
    if body not in FLOW_BODY_MODES:
        raise ApiError(400, f"body 는 preview 또는 full (현재 값: {body!r})")
    flow = svc.get(flow_id, body)
    if flow is None:
        raise ApiError(404, f"알 수 없는 플로우: {flow_id}")
    return _as_dict(flow)


def flow_stats(engine: Engine, session: str | None = None) -> dict[str, Any]:
    return dict(traffic_service(engine).stats(session) or {})


def flow_hosts(engine: Engine, session: str | None = None) -> list[dict[str, Any]]:
    return [dict(r) for r in traffic_service(engine).hosts(session)]


def flow_sessions(engine: Engine) -> dict[str, Any]:
    svc = traffic_service(engine)
    active = svc.active_session()
    return {"active": _as_dict(active) if active is not None else None, "sessions": [_as_dict(s) for s in svc.sessions()]}


async def flow_session_action(engine: Engine, action: str, **fields: Any) -> dict[str, Any]:
    """POST /api/flows/session (start|stop|update|mark|resume). 서비스 거부: 409 세션 충돌, 404 알 수 없는 세션, 400 action/값 오류."""
    svc = traffic_service(engine)
    action = str(action or "").strip().lower()
    if action not in FLOW_SESSION_ACTIONS:
        raise ApiError(400, f"알 수 없는 action: {action}")
    clean = {k: v for k, v in fields.items() if v is not None}
    if action == "resume" and not clean.get("id"):
        hint = getattr(svc, "resume_hint", None)        # 실제 종료 세션 id 를 적은 안내 (E2E-08), 구형 서비스 대역은 일반 문구
        raise ApiError(400, hint() if callable(hint) else RESUME_ID_REQUIRED)
    try:
        result = await svc.session_action(action, **clean)
    except Exception as e:  # noqa: BLE001
        raise service_error(e) from e
    return _as_dict(result)


def import_roots(svc: Any) -> list[str]:
    """가져오기 허용 디렉터리 (traffic.import_dirs, 프로젝트 디렉터리, 증적 디렉터리) 절대 경로 목록 — FlowService.import_allowed 와 같은 규칙."""
    cfg = getattr(svc, "config", None)
    candidates = list(getattr(cfg, "import_dirs", None) or []) + [getattr(svc, "project_dir", None), getattr(svc, "evidence_dir", None)]
    out: list[str] = []
    for root in candidates:
        if not root:
            continue
        try:
            text = str(Path(root).expanduser().resolve())
        except (OSError, RuntimeError):
            text = str(root)
        if text not in out:
            out.append(text)
    return out


def import_scope_detail(svc: Any) -> str:
    """400 detail: 설정 키 이름만이 아니라 실제 허용 디렉터리를 적어 파일을 어디에 두어야 하는지 알린다 (로컬 운영자 전용 대시보드)."""
    roots = import_roots(svc)
    if not roots:
        return IMPORT_SCOPE_DETAIL
    return f"{IMPORT_SCOPE_DETAIL} (허용 디렉터리: {' ; '.join(roots)} → 다른 위치는 traffic.import_dirs 에 추가)"


async def flow_import(engine: Engine, path: str, kind: str | None = None, session: str | None = None,
                      responses: str | None = None, force: bool = False) -> dict[str, Any]:
    """POST /api/flows/import. 경로 허용 범위(import_allowed) 밖 400, 파일 없음 404, 형식 미상 400 (서비스 문구).
    force 는 같은 내용(sha256 일치)을 이미 가져온 파일의 건너뜀(D9)을 해제한다 (지정했을 때만 서비스에 전달: 키워드를 모르는 구현과 호환).

    범위 검사는 path 와 responses(Burp 로그 응답 파일) 모두에 존재 여부 확인보다 먼저 적용한다 (범위 밖 경로는 있든 없든 같은 400:
    범위 밖 파일 내용을 읽지 않고, 404/200 차이로 경로 존재 여부도 드러내지 않는다)."""
    svc = traffic_service(engine)
    text = str(path or "").strip()
    if not text:
        raise ApiError(400, "가져오기 파일 경로 필요")
    second = str(responses or "").strip() or None
    allowed = getattr(svc, "import_allowed", None)
    if callable(allowed) and (not allowed(text) or (second is not None and not allowed(second))):
        raise ApiError(400, import_scope_detail(svc))
    extra: dict[str, Any] = {"force": True} if force else {}
    try:
        report = await svc.import_file(text, kind=kind or None, session=session or None, responses=second, **extra)
    except Exception as e:  # noqa: BLE001
        raise service_error(e) from e
    return _as_dict(report)


async def flow_ingest(engine: Engine, events: list[Any], *, source_ip: str | None = None) -> tuple[int, dict[str, Any]]:
    """봉투 검사·대기열 투입 (svc.ingest) → (HTTP 상태, 응답 본문). 1건 이상 수락 200, 0건 400, 대기열 포화 429."""
    svc = traffic_service(engine)
    try:
        report = await svc.ingest(list(events), source_ip=source_ip)
    except Exception as e:  # noqa: BLE001
        err = service_error(e)
        if err.status_code == 429 or "대기열 포화" in err.detail:
            raise ApiError(429, INGEST_QUEUE_FULL_DETAIL) from e
        raise err from e
    data = _as_dict(report) or {}
    accepted = int(data.get("accepted") or 0)
    payload = {"ok": accepted > 0, "accepted": accepted, "rejected": list(data.get("rejected") or []), "session": data.get("session")}
    if accepted <= 0:
        payload["detail"] = INGEST_NONE_ACCEPTED_DETAIL
        return 400, payload
    return 200, payload


def parse_ingest_body(raw: bytes) -> FlowIngestBody:
    """수신 본문 → FlowIngestBody. JSON 오류 400, 스키마 불일치 400, 500건 초과 413."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:   # RecursionError: 과도한 중첩 배열·객체
        raise ApiError(400, INGEST_BAD_JSON_DETAIL) from e
    if not isinstance(data, dict):
        raise ApiError(400, INGEST_BAD_JSON_DETAIL)
    schema = data.get("schema")
    if isinstance(data.get("events"), list):
        events, batch = list(data["events"]), True
    elif "event" in data:
        events, batch = [data], False
    else:
        raise ApiError(400, INGEST_BAD_JSON_DETAIL)
    if schema != FLOW_EVENT_SCHEMA:
        raise ApiError(400, f"알 수 없는 플로우 스키마: {schema}")
    if len(events) > INGEST_MAX_EVENTS:
        raise ApiError(413, INGEST_TOO_LARGE_DETAIL)
    return FlowIngestBody(schema=str(schema), events=events, batch=batch)


def decompress_ingest(raw: bytes, encoding: str | None) -> bytes:
    """Content-Encoding gzip/deflate 해제 (32 MiB 상한, 남는 입력·미완료 스트림은 413). 지원하지 않는 인코딩은 400."""
    enc = (encoding or "").strip().lower()
    if not enc or enc == "identity":
        return raw
    if enc in ("gzip", "x-gzip"):
        wbits_options = (16 + zlib.MAX_WBITS,)
    elif enc == "deflate":
        wbits_options = (zlib.MAX_WBITS, -zlib.MAX_WBITS)      # zlib 래핑 우선, 실패 시 raw deflate
    else:
        raise ApiError(400, INGEST_BAD_ENCODING_DETAIL)
    last_error: Exception | None = None
    for wbits in wbits_options:
        d = zlib.decompressobj(wbits)
        out = bytearray()
        data = raw
        try:
            # 1 MiB 단위로 풀어 상한 초과 시 바로 중단한다 (압축 폭탄이 32 MiB 를 통째로 할당하게 두지 않음)
            while True:
                chunk = d.decompress(data, DECOMPRESS_CHUNK)
                out += chunk
                if len(out) > INGEST_MAX_DECOMPRESSED:
                    raise ApiError(413, INGEST_DECOMPRESS_DETAIL)
                data = d.unconsumed_tail
                if d.eof:
                    break
                if not data and not chunk:
                    raise ApiError(413, INGEST_DECOMPRESS_DETAIL)       # 스트림 미완료 (eof 없음)
        except zlib.error as e:
            last_error = e
            continue
        if d.unconsumed_tail:
            raise ApiError(413, INGEST_DECOMPRESS_DETAIL)
        return bytes(out)
    raise ApiError(400, INGEST_BAD_ENCODING_DETAIL) from last_error


def _ingest_policy(svc: Any) -> tuple[bool, str | None]:
    """(루프백 외 피어 허용 여부, Bearer 토큰). 서비스의 config(TrafficConfig) 또는 서비스 속성에서 읽는다."""
    cfg = getattr(svc, "config", None)
    allow = getattr(cfg, "allow_remote_ingest", None) if cfg is not None else None
    token = getattr(cfg, "ingest_token", None) if cfg is not None else None
    if allow is None:
        allow = getattr(svc, "allow_remote_ingest", False)
    if token is None:
        token = getattr(svc, "ingest_token", None)
    return bool(allow), (str(token) if token else None)


def pin_ref_valid(kind: str, ref: str) -> bool:
    """수동 지정 증적 참조 형식: flow → 'f-<16진>', hook → '<세션 id>:<seq>' (세션 생략 ':<seq>'·'<seq>' 는 현재 세션)."""
    text = str(ref or "").strip()
    if kind == "flow":
        return bool(FLOW_REF_RX.match(text))
    session, _, seq = text.rpartition(":")
    return seq.isdigit() and (not session or is_session_id(session))


def pin_evidence(engine: Engine, item_id: str, kind: str, ref: str, note: str | None = None, action: str = "pin") -> dict[str, Any]:
    """POST /api/items/{id}/pins → item_payload. 알 수 없는 항목·참조 404, 종류·action·상한 오류 400.

    지정(pin)은 참조 형식(pin_ref_valid)을 먼저 검사해 형식 밖 값(경로 등)을 서비스 조회에 넘기지 않는다 (404 '알 수 없는 증적 참조').
    해제(unpin)는 이미 저장된 항목만 대조하므로 형식과 무관하게 기존 참조를 지울 수 있다."""
    if item_id not in engine.items:
        raise ApiError(404, f"알 수 없는 항목: {item_id}")
    if action not in ("pin", "unpin"):
        raise ApiError(400, f"action 은 pin 또는 unpin (현재 값: {action!r})")
    if kind not in PINNED_KINDS:
        raise ApiError(400, f"증적 종류는 {' 또는 '.join(PINNED_KINDS)} (현재 값: {kind!r})")
    text = str(ref or "").strip()
    if action == "pin" and text and not pin_ref_valid(kind, text):
        raise ApiError(404, f"알 수 없는 증적 참조: {text}")
    try:
        engine.pin_evidence(item_id, kind, ref, note, action)
    except KeyError as e:
        raise ApiError(404, _error_text(e)) from e
    except ValueError as e:
        raise ApiError(400, _error_text(e)) from e
    return engine.item_payload(item_id)


# ---------------------------------------------------------------------------- 앱

def create_app(engine: Engine, *, manage_lifecycle: bool = True, allowed_origins: Iterable[str] = (),
               allowed_hosts: Iterable[str] = ()) -> FastAPI:
    """FastAPI 앱. allowed_origins: 동일 출처 외에 허용할 Origin, allowed_hosts: IP 주소·localhost 외에 허용할 Host 이름
    (make_uvicorn_server 가 서버 바인드 이름·장비 호스트명을 app.state.allowed_hosts 에 더한다)."""
    allowed = tuple(allowed_origins)
    host_names = {_host_name(h) for h in allowed_hosts if h} - {""}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if manage_lifecycle:
            await engine.start()
        try:
            yield
        finally:
            if manage_lifecycle:
                await engine.stop()

    app = FastAPI(title="x-raygun", lifespan=lifespan)
    app.state.engine = engine
    app.state.allowed_hosts = host_names
    app.add_middleware(HostGuardMiddleware, allowed=host_names)       # 안쪽: Host 거부 응답에도 보안 헤더가 붙는다
    app.add_middleware(SecurityHeadersMiddleware)
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError):
        return JSONResponse(status_code=exc.status_code, content=exc.payload())

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        """pydantic 검증 실패(쿼리·경로·본문)도 다른 거부와 같은 한국어 detail 한 줄로 (상태 422 유지, issues 에 위치별 내역)."""
        detail, issues = validation_error_detail(exc.errors())
        return JSONResponse(status_code=422, content={"detail": detail, "issues": issues})

    async def require_same_origin(request: Request) -> None:
        if not origin_allowed(request.headers.get("origin"), request.headers.get("host"), request.url.scheme, allowed):
            raise HTTPException(403, CROSS_ORIGIN_DETAIL)

    guarded = [Depends(require_same_origin)]

    async def require_ingest_auth(request: Request) -> None:
        """POST /api/flows 수신 보호 (§6.6): 서비스 존재 → Origin → 루프백/allow_remote_ingest → Bearer 토큰 → Content-Length·선언 크기."""
        svc = traffic_service(engine)
        if not origin_allowed(request.headers.get("origin"), request.headers.get("host"), request.url.scheme, allowed):
            raise ApiError(403, CROSS_ORIGIN_DETAIL)
        allow_remote, token = _ingest_policy(svc)
        peer = request.client.host if request.client else ""
        if not allow_remote and not is_loopback_host(peer):
            raise ApiError(403, INGEST_REMOTE_DETAIL)
        if token:
            auth = request.headers.get("authorization") or ""
            scheme, _, value = auth.strip().partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(value.strip().encode("utf-8"), token.encode("utf-8")):
                raise ApiError(401, INGEST_TOKEN_DETAIL)
        length = request.headers.get("content-length")
        if length is None or not length.strip().isdigit():
            raise ApiError(411, INGEST_LENGTH_DETAIL)
        if int(length) > INGEST_MAX_BODY:
            raise ApiError(413, INGEST_TOO_LARGE_DETAIL)

    @app.get("/")
    async def index():
        return FileResponse(str(WEB_DIR / "index.html"))

    @app.get("/api/snapshot")
    async def snapshot() -> dict[str, Any]:
        return engine.snapshot()

    @app.get("/api/summary")
    async def summary() -> dict[str, Any]:
        return engine.summary()

    @app.get("/api/items")
    async def items() -> list[dict[str, Any]]:
        return [engine.item_payload(i) for i in engine.items]

    @app.get("/api/items/{item_id}")
    async def item(item_id: str) -> dict[str, Any]:
        if item_id not in engine.items:
            raise HTTPException(404, f"알 수 없는 항목: {item_id}")
        return engine.item_payload(item_id)

    @app.post("/api/items/{item_id}/status", dependencies=guarded)
    async def set_status(item_id: str, body: StatusBody) -> dict[str, Any]:
        if item_id not in engine.items:
            raise HTTPException(404, f"알 수 없는 항목: {item_id}")
        if body.status is not None and body.status not in {s.value for s in Status}:
            raise HTTPException(400, f"잘못된 상태 값: {body.status}")
        try:
            await engine.set_status(item_id, body.status, body.note, by=body.by)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return engine.item_payload(item_id)

    @app.post("/api/items/{item_id}/run", dependencies=guarded)
    async def run_item(item_id: str, unlock: bool = False) -> dict[str, Any]:
        if item_id not in engine.items:
            raise HTTPException(404, f"알 수 없는 항목: {item_id}")
        if not engine.items[item_id].checks:
            raise HTTPException(400, MANUAL_DETAIL)
        if engine.states[item_id].locked and not unlock:
            raise HTTPException(409, LOCKED_DETAIL)
        engine._spawn(engine.run_item(item_id, by="request", unlock=unlock))
        return {"ok": True, "item": item_id, "unlock": unlock}

    @app.post("/api/items/{item_id}/pins", dependencies=guarded)
    async def item_pins(item_id: str, body: PinBody) -> dict[str, Any]:
        """플로우·후킹 이벤트를 항목의 수동 지정 증적으로 기록·해제 (ItemState.pinned, WS item 이벤트 발행)."""
        return pin_evidence(engine, item_id, body.kind, body.ref, body.note, body.action)

    @app.post("/api/run-all", dependencies=guarded)
    async def run_all(include_locked: bool = False) -> dict[str, Any]:
        engine._spawn(engine.run_all(by="request", include_locked=include_locked))
        return {"ok": True}

    @app.get("/api/checks")
    async def checks() -> list[dict[str, Any]]:
        return [{"name": c.name, "description": c.description, "platforms": list(c.platforms)} for c in list_checks()]

    @app.get("/api/device")
    async def device() -> dict[str, Any]:
        """기기 연결 상태·점검 환경·아티팩트 (스냅샷의 device/environment/artifact 와 동일). engine 에 hooks/traffic 요약(§6.6) 포함."""
        snap_device = dict(engine._device)
        return {"device": snap_device, "environment": engine._environment, "artifact": engine._artifact,
                "engine": engine.engine_info()}

    # ------------------------------------------------------------------ 후킹
    @app.get("/api/hooks")
    async def hooks_get() -> dict[str, Any]:
        return hooks_status(engine)

    @app.get("/api/hooks/scripts")
    async def hooks_scripts_get() -> list[dict[str, Any]]:
        return hooks_scripts(engine)

    @app.get("/api/hooks/events")
    async def hooks_events_get(script: str | None = None, item: str | None = None, kind: str | None = None, since: int = 0,
                               limit: int = 200) -> dict[str, Any]:
        return hook_events(engine, script, item, kind, since, limit)

    @app.get("/api/hooks/scripts/{name:path}/source")
    async def hooks_script_source(name: str):
        script_name, source = hook_script_source(engine, name)
        return PlainTextResponse(source, media_type="text/plain; charset=utf-8",
                                 headers={"Content-Disposition": attachment_disposition(f"{script_name}.js"),
                                          "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})

    @app.post("/api/hooks/attach", dependencies=guarded)
    async def hooks_attach(body: HookAttachBody | None = None) -> dict[str, Any]:
        return await hook_command(engine, "attach", body=body.model_dump() if body else {})

    @app.post("/api/hooks/detach", dependencies=guarded)
    async def hooks_detach() -> dict[str, Any]:
        return await hook_command(engine, "detach")

    @app.post("/api/hooks/restart", dependencies=guarded)
    async def hooks_restart(body: HookAttachBody | None = None) -> dict[str, Any]:
        return await hook_command(engine, "restart", body=body.model_dump() if body else {})

    @app.post("/api/hooks/import", dependencies=guarded)
    async def hooks_import(body: HookImportBody) -> dict[str, Any]:
        return await hook_command(engine, "import", body=body.model_dump())

    @app.post("/api/hooks/probe", dependencies=guarded)
    async def hooks_probe() -> dict[str, Any]:
        return await hook_command(engine, "probe")

    @app.post("/api/hooks/scripts/{name:path}/load", dependencies=guarded)
    async def hooks_script_load(name: str, body: ScriptLoadBody | None = None) -> dict[str, Any]:
        return await hook_command(engine, "load", name, body.model_dump() if body else {})

    @app.post("/api/hooks/scripts/{name:path}/unload", dependencies=guarded)
    async def hooks_script_unload(name: str) -> dict[str, Any]:
        return await hook_command(engine, "unload", name)

    @app.post("/api/hooks/scripts/{name:path}/post", dependencies=guarded)
    async def hooks_script_post(name: str, body: ScriptPostBody) -> dict[str, Any]:
        return await hook_command(engine, "post", name, body.model_dump())

    # ------------------------------------------------------------------ 트래픽
    @app.post("/api/flows", dependencies=[Depends(require_ingest_auth)])
    async def flows_ingest(request: Request):
        """프록시 애드온 수신: 본문은 스트림으로 8 MiB 상한까지만 읽고, gzip/deflate 는 32 MiB 상한으로 해제한다."""
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > INGEST_MAX_BODY:
                raise ApiError(413, INGEST_TOO_LARGE_DETAIL)
            chunks.append(chunk)
        raw = decompress_ingest(b"".join(chunks), request.headers.get("content-encoding"))
        body = parse_ingest_body(raw)
        peer = request.client.host if request.client else None
        status_code, payload = await flow_ingest(engine, body.events, source_ip=peer)
        return JSONResponse(status_code=status_code, content=payload)

    @app.get("/api/flows")
    async def flows_list(session: str | None = None, host: str | None = None, kind: str | None = None, scheme: str | None = None,
                         status: int | None = None, tag: str | None = None, attr_min: float | None = None, since: str | None = None,
                         until: str | None = None, q: str | None = None, limit: int = 200, offset: int = 0,
                         order: str = "desc") -> dict[str, Any]:
        return flows_query(engine, session=session, host=host, kind=kind, scheme=scheme, status=status, tag=tag, attr_min=attr_min,
                           since=since, until=until, q=q, limit=limit, offset=offset, order=order)

    @app.get("/api/flows/stats")
    async def flows_stats(session: str | None = None) -> dict[str, Any]:
        return flow_stats(engine, session)

    @app.get("/api/flows/hosts")
    async def flows_hosts(session: str | None = None) -> list[dict[str, Any]]:
        return flow_hosts(engine, session)

    @app.get("/api/flows/sessions")
    async def flows_sessions() -> dict[str, Any]:
        return flow_sessions(engine)

    @app.post("/api/flows/session", dependencies=guarded)
    async def flows_session(body: FlowSessionBody) -> dict[str, Any]:
        fields = body.model_dump(exclude={"action"})
        return await flow_session_action(engine, body.action, **fields)

    @app.post("/api/flows/import", dependencies=guarded)
    async def flows_import(body: FlowImportBody) -> dict[str, Any]:
        return await flow_import(engine, body.path, body.kind, body.session, body.responses, force=bool(body.force))

    @app.get("/api/flows/{flow_id}")
    async def flows_detail(flow_id: str, body: str = "preview") -> dict[str, Any]:
        return flow_detail(engine, flow_id, body)

    # ------------------------------------------------------------------ 증적·리포트·WS
    @app.get("/evidence/{path:path}")
    async def evidence(path: str):
        """플러그인이 evidence_dir 에 남긴 파일 제공. evidence_dir 밖·없는 파일은 404. 확장자별 media type·첨부 정책 적용."""
        full = resolve_evidence_path(engine.target.evidence_dir, path)
        if full is None:
            raise HTTPException(404, EVIDENCE_NOT_FOUND_DETAIL)
        media_type, inline = evidence_media_type(full.name)
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if not inline:
            headers["Content-Disposition"] = attachment_disposition(full.name)
        try:            # 연 시점 크기로 고정한 사본 (기록 중인 jsonl 이 전송 중 늘어도 Content-Length 와 본문 일치)
            size, data, fileobj = await asyncio.to_thread(open_evidence_snapshot, full)
        except (OSError, ValueError):
            raise HTTPException(404, EVIDENCE_NOT_FOUND_DETAIL) from None
        if fileobj is None:
            return Response(content=data, media_type=media_type, headers=headers)
        return BoundedFileResponse(fileobj, size, media_type=media_type, headers=headers)

    @app.get("/api/report.md")
    async def report_md():
        """Markdown 리포트: 스냅샷에 트래픽 세션 목록·호스트 인벤토리·가져오기 기록·우회 구간을 보강해 렌더링한다 (§8.6)."""
        snap = enrich_snapshot(engine.snapshot(), traffic=getattr(engine, "traffic", None), hooks=getattr(engine, "hooks", None))
        return PlainTextResponse(render_markdown(snap), media_type="text/markdown; charset=utf-8")

    @app.websocket("/ws")
    async def ws(websocket: WebSocket):
        if not origin_allowed(websocket.headers.get("origin"), websocket.headers.get("host"),
                              websocket.url.scheme, allowed):
            await websocket.close(code=1008, reason="origin not allowed")
            return
        await websocket.accept()
        q = engine.subscribe()
        recv: asyncio.Future | None = None
        get: asyncio.Future | None = None
        try:
            snap = engine.snapshot()
            last_snapshot_seq = int(snap.get("seq", 0))
            await websocket.send_json(snap)
            recv = asyncio.ensure_future(websocket.receive_text())
            get = asyncio.ensure_future(q.get())
            while True:
                done, _ = await asyncio.wait({recv, get}, return_when=asyncio.FIRST_COMPLETED)
                if get in done:
                    event = get.result()
                    get = asyncio.ensure_future(q.get())
                    seq = int(event.get("seq", 0))
                    if event.get("type") == "snapshot":
                        last_snapshot_seq = max(last_snapshot_seq, seq)
                        await websocket.send_json(event)
                    elif seq >= last_snapshot_seq:
                        # 방금 보낸 스냅샷보다 오래된 이벤트는 건너뛴다 (최신 상태를 과거 이벤트가 덮어쓰지 않도록)
                        await websocket.send_json(event)
                if recv in done:
                    try:
                        msg = recv.result()
                    except (WebSocketDisconnect, RuntimeError):
                        break
                    if msg == "snapshot":
                        snap = engine.snapshot()
                        last_snapshot_seq = int(snap.get("seq", 0))
                        await websocket.send_json(snap)
                    recv = asyncio.ensure_future(websocket.receive_text())
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            engine.unsubscribe(q)
            settle_futures(recv, get)

    return app


def settle_futures(*futures: asyncio.Future | None) -> None:
    """WS 처리 종료 시 남은 future 정리: 진행 중이면 취소하고, 이미 끝났으면 결과·예외를 소비한다. 클라이언트가 이벤트 전송 중에 끊으면
    receive_text() future 가 WebSocketDisconnect 로 끝난 채 남는데, 그 예외를 읽지 않으면 asyncio 가 가비지 수집 때 'Task exception was
    never retrieved' 추적을 서버 콘솔에 출력한다 (VERIFY-r2 비차단 메모 1)."""
    for fut in futures:
        if fut is None:
            continue
        if not fut.done():
            fut.cancel()
        elif not fut.cancelled():
            fut.exception()              # 소비 표시 (끊긴 연결의 예외는 정상 종료 경로)


def make_uvicorn_server(app: FastAPI, host: str, port: int, log_level: str = "warning"):
    """uvicorn 서버 생성. host 의 IPv6 대괄호는 떼고 바인드한다 ('[::1]' → '::1': uvicorn·asyncio 는 대괄호 표기를 해석하지 못함),
    안내 문구의 주소는 대괄호 표기([::1]:8765)."""
    import uvicorn

    host = bind_host(host)
    engine = getattr(app.state, "engine", None)
    hosts = getattr(app.state, "allowed_hosts", None)
    if isinstance(hosts, set):
        hosts.update(bind_host_names(host))           # --host 로 지정한 이름·LAN 노출 시 장비 호스트명으로 접속 허용
    if engine is not None and (not is_loopback_host(host) or is_wildcard_host(host)):
        engine.add_startup_note(
            f"서버가 {url_host(host)}:{port} 에 바인드됨 → 인증 없는 API·대시보드가 네트워크에 노출, 격리된 진단망에서만 사용", "warn")
    # ws="auto": uvicorn 이 지원하는 최신 websockets 구현(websockets-sansio)을 선택한다. 레거시 "websockets" 구현은
    # uvicorn 0.54 에서 폐기 예정 경고를 출력한다.
    config = uvicorn.Config(app, host=host, port=port, log_level=log_level, ws="auto")

    class Server(uvicorn.Server):
        async def shutdown(self, sockets: Any = None) -> None:
            """uvicorn 은 열린 요청이 끝난 뒤에야 엔진을 종료한다. 부착 요청(hooks attach --mode spawn)이 열려 있으면 일시 정지된 앱의 재개가
            그만큼 늦으므로 후킹 서비스 종료를 먼저 시작한다 (그 요청도 이때 끝난다). 엔진의 stop() 은 같은 종료의 완료를 기다린다."""
            begin_stop = getattr(engine, "begin_stop", None)
            early = asyncio.ensure_future(begin_stop()) if callable(begin_stop) else None
            await super().shutdown(sockets)
            del early                                 # 작업이 끝까지 돌도록 참조만 유지한다

    return Server(config)
