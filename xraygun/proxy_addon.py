"""xraygun mitmproxy 애드온: 프록시 플로우를 xraygun 수집 API(POST /api/flows)로 전달 (DESIGN §6.3 (a), R2 §1.8 시제품의 운영판).

독립 모듈: 표준 라이브러리와 mitmproxy 만 사용하며 xraygun 패키지를 가져오지 않음 (mitmdump 의 별도 가상 환경·pipx 설치에서 실행).
mitmproxy 가 없는 환경에서도 모듈 가져오기는 가능 (마스킹·배치 전송 단위 시험용), 후크는 mitmdump 안에서만 호출.

실시간 캡처 (USB 전송: 기기 프록시 127.0.0.1:8080 + adb reverse):
  mitmdump -s "/절대/경로/xraygun/proxy_addon.py" --set xraygun_url=http://127.0.0.1:8765/api/flows --set xraygun_session=auto [-w capture.mitm]
  Wi-Fi 전송: --listen-host <호스트 LAN 주소> 추가, 리스너 포트가 8080 이 아니면 --listen-port <포트> 추가
  수집 토큰: 환경 변수 XRAYGUN_INGEST_TOKEN 권장 (--set xraygun_token=... 지정은 프로세스 목록에 노출)
TLS 하한 하향 단계 (NETWORK-03, 앱의 TLS1.0/1.1 수락 여부 확인):
  위 명령에 --set tls_version_client_min=TLS1 추가
  (mitmproxy 12.3.1 addons/tlsconfig.py 옵션, 값 UNBOUNDED | SSL3 | TLS1 | TLS1_1 | TLS1_2 | TLS1_3, 기본 TLS1_2)
저장 파일 재생 (.mitm, HAR 자동 감지):
  mitmdump -nr saved.mitm -s "/절대/경로/xraygun/proxy_addon.py" --set xraygun_url=http://127.0.0.1:8765/api/flows
자체 시험 (mitmproxy 설치 환경, taddons·tflow 기반):
  python -m xraygun.proxy_addon --selftest

이벤트 (스키마 xraygun.flow/1): response·error (HTTP 플로우당 하나), websocket_message, tls_failed_client (SNI·오류 문구 = 피닝·CA
미신뢰 증적), tls_established_client (클라이언트 연결당 1회), tcp_end·tcp_error (비HTTP TCP 플로우: 메시지·바이트 수, 내용 미전송).
전송값 (xraygun_mask_mode): off(기본)는 헤더·URL·쿼리·본문·WebSocket 텍스트를 원문 그대로 전송, full·partial 은 아래 규칙으로 가려 전송.
어느 모드에서나 JWT 정보(alg·exp·iat 등)와 토큰 쿼리 키를 원문에서 먼저 추출해 derived 블록에 담음 (derive-then-mask).
  - 헤더 (xraygun_mask_headers, full·partial 에만 적용): Authorization 류는 스킴 유지 후 비밀값 <masked:N>, Cookie 는 값만, Set-Cookie 는 속성
    (Secure·HttpOnly·SameSite 등) 유지 후 값만, 이름이 자격증명을 뜻하는 헤더는 값 전체, 그 밖의 헤더는 값 안의 JWT(X-JWT 등)와
    URL(Referer·Location·Link·Refresh 등의 토큰 쿼리 키·프래그먼트 토큰·userinfo)
  - URL: 토큰 쿼리 키(token·access_token·code·password 등)의 값, 20자 이상 base64url 경로 구간, userinfo
  - 본문·WebSocket 텍스트: 자격증명 키(password·token·secret·otp·card 등)의 JSON·폼·multipart·XML 값
  - JWT: full 은 전체 <masked:N>, partial 은 헤더·클레임 유지 후 서명만 <masked:N> (서명 없는 토큰은 그대로 = alg=none 판정 근거)
  - 개인정보 패턴·입력 마커는 서버가 판정하도록 남김 (서버가 수집 단계에서 traffic.mask_mode 에 따라 처리)
본문: Content-Type 우선 바이너리 판정(그다음 NUL 바이트, 출력 가능 비율), 텍스트는 charset 해석 후 xraygun_body_limit 바이트까지,
  바이너리는 같은 상한까지 base64. 전체 본문의 크기·SHA-256 은 항상 전송, 스트리밍 본문은 present=false·streamed=true.
  Content-Encoding(gzip·deflate·br·zstd)은 msg.content(상한 없는 전체 해제) 대신 raw_content 를 xraygun_body_limit + 4 KiB 까지만
  해제 (압축 폭탄이 프록시를 멈추지 않게). 상한을 넘는 본문은 truncated=true, 크기 미상(size=null), SHA-256 은 전송 바이트 기준.
전송: 배치 {"schema": "xraygun.flow/1", "events": [...]}, 8 KiB 초과 시 gzip, Content-Length 항상 포함, User-Agent
  xraygun-mitm-forwarder/<mitmproxy 버전>, 토큰이 있으면 Authorization: Bearer (xraygun_token 또는 XRAYGUN_INGEST_TOKEN),
  배치당 3회 시도와 지수 대기, 413·429 응답은 배치 절반 분할, 큐 포화·용량 초과는 폐기 후 누적 건수 기록. 수집 서버 연결 실패(xraygun serve
  재시작·미실행)는 이벤트를 폐기하지 않고 대기열(xraygun_queue 건·128MiB)에 보존했다가 1→2→5→10→30초 간격으로 재시도, 재연결 시 순서대로 전송.
  프록시 데이터 경로는 전송을 기다리지 않음: 후크는 참조만 담아 큐에 넣고 정규화·마스킹·전송은 전용 스레드에서 수행.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import codecs
import collections
import gzip
import hashlib
import http.client
import http.server
import ipaddress
import json
import logging
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from typing import Any, Callable

try:  # mitmdump 안에서는 항상 존재. mitmproxy 미설치 환경(모듈 단위 시험)에서는 None
    from mitmproxy import ctx as _mitm_ctx
    from mitmproxy import exceptions as _mitm_exceptions
    from mitmproxy import version as _mitm_version
except ImportError:  # pragma: no cover - mitmproxy 미설치 환경
    _mitm_ctx = None
    _mitm_exceptions = None
    _mitm_version = None

log = logging.getLogger("xraygun.forwarder")

SCHEMA = "xraygun.flow/1"
DEFAULT_URL = "http://127.0.0.1:8765/api/flows"
_EVENT_NAMES: tuple[str, ...] = ("response", "error", "websocket_message", "tls_failed_client", "tls_established_client", "tcp_end", "tcp_error")
DEFAULT_EVENTS = ",".join(_EVENT_NAMES)
_MASK_MODES: tuple[str, ...] = ("off", "partial", "full")
_TOKEN_ENV = "XRAYGUN_INGEST_TOKEN"
REQUEST_BUILD_FAILED = -1          # 요청을 만들 수 없음 (토큰·주소 형식): 재시도해도 같으므로 즉시 실패 계수 (Burp 확장의 상태 -1 과 같은 의미)
TOKEN_FORMAT_NEED = "줄바꿈·제어 문자 없는 Latin-1 문자열 필요"
USER_AGENT_PREFIX = "xraygun-mitm-forwarder"

GZIP_OVER = 8 * 1024                       # 이 크기를 넘는 배치 본문은 gzip
POST_SOFT_LIMIT = 7 * 1024 * 1024          # 서버 전송 상한(8 MiB) 이전에 배치를 나눈다
SERVER_MAX_EVENTS = 500                    # 서버 배치당 이벤트 상한
ATTEMPTS = 3                               # 배치당 전송 시도 횟수
BACKOFF_S = (0.25, 0.5, 1.0)               # 시도 사이 대기 (초)
RETRY_BACKOFF_S = (1.0, 2.0, 5.0, 10.0, 30.0)   # 수집 서버 연결 실패 후 보존 이벤트 재시도 간격 (유휴 시, 상한 30초)
RETRY_MIN_GAP_S = 2.0                      # 새 배치가 들어오면 마지막 연결 시도 후 이 간격만 지나도 재시도 (복구 지연 ≤ 2초)
POST_TIMEOUT_S = 5.0
DRAIN_S = 10.0                             # done() 의 잔여 전송 대기 상한
QUEUE_BYTES_CAP = 128 * 1024 * 1024        # 대기열이 참조하는 본문 바이트 상한
HOOK_SLICE_OVER = 4 * 1024 * 1024          # 이보다 큰 본문은 후크에서 해시 계산 후 앞부분만 보관
TEXT_SLACK = 4096                          # 마스킹 창 여유 (상한 경계에 걸친 값도 가린 뒤 자른다)
TLS_SEEN_MAX = 4096                        # tls_established_client 중복 억제용 연결 id 기억 수
LIMITS: dict[str, tuple[int, int]] = {"xraygun_body_limit": (0, 4 * 1024 * 1024), "xraygun_batch_size": (1, SERVER_MAX_EVENTS),
                                      "xraygun_batch_ms": (10, 60000), "xraygun_queue": (100, 1_000_000)}

_BINARY_CT_PREFIXES = ("image/", "audio/", "video/", "font/", "model/")
_BINARY_CT = frozenset({
    "application/octet-stream", "application/pdf", "application/zip", "application/gzip", "application/x-tar", "application/wasm",
    "application/x-protobuf", "application/protobuf", "application/grpc", "application/grpc+proto", "application/x-msgpack",
    "application/msgpack", "application/cbor", "application/vnd.android.package-archive",
})
_TEXT_CT = frozenset({
    "application/json", "application/xml", "application/javascript", "application/x-javascript", "application/ecmascript",
    "application/x-www-form-urlencoded", "application/graphql", "application/x-ndjson", "application/problem+json",
})
_MASKED_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-access-token",
    "x-amz-security-token", "x-csrf-token", "x-xsrf-token", "x-session-id", "x-session-token", "x-refresh-token",
})
_AUTH_SCHEMES = ("bearer", "basic", "digest", "token", "apikey", "negotiate", "ntlm", "hoba", "oauth", "mutual")
# 서버(xraygun.flows.masking)와 같은 키 규칙 (독립 모듈이므로 원문을 복제; passphrase·api_key 키의 본문 값은 서버가 저장 전에 가린다)
_TOKEN_PARAM_RX = re.compile(r"(?i)^(token|access_token|id_token|refresh_token|session|sid|jsessionid|api_key|apikey|key|password|pwd|pass|otp|"
                             r"code|auth|secret)$")
_SENSITIVE_KEY_RX = re.compile(r"(?i)(password|passwd|pwd|pin|otp|secret|token|authorization|card|cvv|ssn|rrn|jumin|주민|계좌|비밀번호)")
_JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?")
# 본문에서 토큰을 찾을 때: 단어 중간의 시작은 512자까지만 본다 (eyJ 가 이어지는 긴 본문에서 길이의 제곱 시간 방지). 퍼센트·JSON 이스케이프 뒤는 단어 중간이 아니다
_JWT_SCAN_RX = re.compile(r"eyJ(?:(?:(?<![A-Za-z0-9_-]eyJ)|(?<=%[0-9A-Fa-f]{2}eyJ)|(?<=\\[bfnrt]eyJ)|(?<=\\u[0-9A-Fa-f]{4}eyJ))[A-Za-z0-9_-]{8,}"
                          r"|[A-Za-z0-9_-]{8,512})\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?")
_PLACEHOLDER_RX = re.compile(r"<masked:\d+>")
_PARTIAL_JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.<masked:\d+>")
_LONG_SEGMENT_RX = re.compile(r"^[A-Za-z0-9_-]{20,}$")
_URL_HEADERS = frozenset({"referer", "location", "content-location", "link", "refresh", "origin"})
# 토큰 키 자리의 공개 API 키 형식 (Google AIza…, Mapbox pk.…, Stripe pk_live_/pk_test_): 값은 다른 토큰과 같이 다루고 키 이름만 derived 로 전달
_PUBLIC_KEY_RX = re.compile(r"^(AIza[0-9A-Za-z_-]{35}|pk\.[A-Za-z0-9._-]{20,}|pk_(?:live|test)_[A-Za-z0-9]{10,})$")
_URL_IN_TEXT_RX = re.compile(r"(?i)(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^\s<>\"'`]+")
_JSON_SCALAR_RX = re.compile(r'"(?P<key>(?:[^"\\]|\\.){1,64})"(?P<sep>\s*:\s*)(?P<val>"(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*|true|false|null)')
# 비밀 키의 배열 값 "키": ["값", …] (checks/adb.py mask_json_lists 와 같은 규칙; 이 파일은 단독 실행이라 따로 둔다)
_JSON_LIST_RX = re.compile(r'"(?P<key>(?:[^"\\]|\\.){1,64})"\s*:\s*(?P<open>\[[\s\[]*)')
_JSON_TOKEN_RX = re.compile(r'(?P<text>"(?:[^"\\]|\\[\s\S])*(?:"|\\?\Z))(?P<name>\s*:)?|(?P<open>[\[{])|(?P<close>[\]}])|'
                            r'(?P<bare><(?:masked|marker):\d+(?: \([a-z0-9-]+\))?>|[^\s\[\]{}",:]+)')
_JSON_BARE_LIMIT = 16
_JSON_NUMBER_RX = re.compile(r"-?\d[\d.eE+-]*|<(?:masked|marker):\d+(?: \([a-z0-9-]+\))?>")
# 배열 원소 중 서버의 민감 패턴이 가리고 근거로 기록할 값: 주민등록번호, 카드번호, 휴대폰번호, 이메일, 국제 전화번호
_PERSONAL_VALUE_RX = re.compile(r"\d{6}-[1-4]\d{6}|(?:\d{4}[- ]){3}\d{4}|01[016789]-?\d{3,4}-?\d{4}|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\+\d{9,14}")
_FORM_PAIR_RX = re.compile(r"(?P<key>[^&=\s]{1,64})=(?P<val>[^&\s]*)")
# 줄 처음에서만 시작하고 길이·머리 수를 제한한다: 이름이 여러 번 나오거나 빈 줄이 없는 본문에서 길이의 세제곱 시간이 걸린다
_MULTIPART_RX = re.compile(r'(?m:^)(?P<head>Content-Disposition:[^\r\n]{0,256}?\bname="(?P<key>[^"\r\n]{1,64})"[^\r\n]{0,1024}\r?\n'
                           r'(?:[^\r\n]+\r?\n){0,16}\r?\n)'
                           r'(?P<val>[^\r\n]*)', re.I)
_XML_ELEMENT_RX = re.compile(r"<(?P<key>[A-Za-z_][\w.:-]{0,63})(?P<attrs>\s[^<>]*)?>(?P<val>[^<>]{1,4096})</(?P=key)>")
_CHARSET_RX = re.compile(r"charset\s*=\s*[\"']?([A-Za-z0-9._:-]+)", re.I)
# 헤더 이름 휴리스틱: 단독으로 자격증명을 뜻하는 토큰과 함께 있어야 하는 토큰 조합 (서버 sensitive_name 의 strong 규칙 요약)
_NAME_STRONG = frozenset({"password", "passwd", "passphrase", "pwd", "pw", "pass", "passcode", "pincode", "otp", "secret", "credential",
                          "credentials", "cvv", "cvc", "ssn", "rrn", "jumin", "iban", "apikey", "privatekey", "secretkey", "authtoken",
                          "accesstoken", "refreshtoken", "idtoken", "sessionid", "sessionkey", "sessiontoken", "cardno", "cardnumber",
                          "accountno", "accountnumber", "userpw"})
_NAME_PAIRS = {"token": frozenset({"auth", "access", "refresh", "session", "bearer", "jwt", "oauth", "id", "login", "api", "secret"}),
               "key": frozenset({"api", "private", "secret", "aes", "enc", "encryption", "master", "hmac", "sign", "signing", "rsa"}),
               "session": frozenset({"id", "key", "token"})}
_PIN_UI = frozenset({"map", "marker", "location", "icon", "color", "tab", "tabs", "widget", "board", "note", "notes", "pinned"})

_STOP = object()          # 작업 스레드 종료 신호
_LOOPBACK_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost")


class SettingsError(ValueError):
    """애드온 옵션 값 오류 (mitmdump 안에서는 OptionsError 로 바꿔 옵션 변경을 되돌린다)."""


class ForwarderSettings:
    """mitmproxy 옵션의 사본 (configure 시점에 검증해 작업 스레드가 읽는다).

    dataclass 를 쓰지 않는 이유: mitmdump 는 스크립트를 sys.modules 에 등록하지 않고 실행하므로 지연 평가 주석과 dataclass 의
    조합이 모듈 조회에서 실패한다 (mitmproxy addons/script.py load_script).
    """

    FIELDS = ("url", "token", "session", "body_limit", "mask_headers", "mask_mode", "batch_size", "batch_ms", "queue", "events",
              "insecure_env_proxy")

    def __init__(self, *, url: str = DEFAULT_URL, token: str = "", session: str = "auto", body_limit: int = 262144,
                 mask_headers: bool = True, mask_mode: str = "off", batch_size: int = 20, batch_ms: int = 200, queue: int = 10000,
                 events: frozenset[str] | None = None, insecure_env_proxy: bool = False) -> None:
        self.url = url
        self.token = token
        self.session = session
        self.body_limit = body_limit
        self.mask_headers = mask_headers
        self.mask_mode = mask_mode
        self.batch_size = batch_size
        self.batch_ms = batch_ms
        self.queue = queue
        self.events = frozenset(_EVENT_NAMES) if events is None else frozenset(events)
        self.insecure_env_proxy = insecure_env_proxy

    def __repr__(self) -> str:
        shown = {name: getattr(self, name) for name in self.FIELDS if name != "token"}
        return f"ForwarderSettings({shown}, token={'설정' if self.token else '미설정'})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ForwarderSettings) and all(getattr(self, n) == getattr(other, n) for n in self.FIELDS)

    def resolved_token(self) -> str:
        """xraygun_token, 비어 있으면 환경 변수 XRAYGUN_INGEST_TOKEN (명령줄에 비밀값을 남기지 않는 경로)."""
        return self.token or os.environ.get(_TOKEN_ENV, "") or ""


def token_problem(token: str) -> str | None:
    """수집 토큰을 HTTP 머리 값(Authorization: Bearer …)으로 보낼 수 있는지: 제어 문자(U+0000-U+001F, U+007F)·Latin-1 밖 문자(U+0100 이상)
    불허. 문제가 없으면 None, 있으면 'N자, M번째 문자 U+XXXX' (토큰 값은 싣지 않음). Burp·Caido 전송 확장과 같은 규칙."""
    for i, ch in enumerate(token):
        code = ord(ch)
        if code < 0x20 or code == 0x7F or code > 0xFF:
            return f"{len(token)}자, {i + 1}번째 문자 U+{code:04X}"
    return None


def settings_from_options(options: Any) -> ForwarderSettings:
    """mitmproxy 옵션 객체(또는 같은 속성을 가진 객체) → 검증된 ForwarderSettings. 오류는 SettingsError (한국어 문구)."""
    def opt(name: str, default: Any) -> Any:
        return getattr(options, name, default)

    url = str(opt("xraygun_url", DEFAULT_URL) or "").strip()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SettingsError(f"xraygun_url 은 http:// 또는 https:// 주소 (현재 값: {url!r})")
    mode = str(opt("xraygun_mask_mode", "off") or "off").strip().lower()
    if mode not in _MASK_MODES:
        raise SettingsError(f"xraygun_mask_mode 는 off, partial 또는 full (현재 값: {mode!r})")
    numbers: dict[str, int] = {}
    for name, default in (("xraygun_body_limit", 262144), ("xraygun_batch_size", 20), ("xraygun_batch_ms", 200), ("xraygun_queue", 10000)):
        raw = opt(name, default)
        lo, hi = LIMITS[name]
        if isinstance(raw, bool) or not isinstance(raw, int) or not lo <= raw <= hi:
            raise SettingsError(f"{name} 은 {lo} 이상 {hi} 이하 정수 (현재 값: {raw!r})")
        numbers[name] = int(raw)
    names = [n.strip() for n in str(opt("xraygun_events", DEFAULT_EVENTS) or "").split(",") if n.strip()]
    unknown = [n for n in names if n not in _EVENT_NAMES]
    if unknown or not names:
        raise SettingsError(f"xraygun_events 에 알 수 없는 이벤트: {', '.join(unknown) or '(비어 있음)'} (허용: {DEFAULT_EVENTS})")
    events = set(names)
    if events & {"tcp_end", "tcp_error"}:            # 비HTTP TCP 플로우는 둘 중 하나로 끝나므로 함께 켠다
        events |= {"tcp_end", "tcp_error"}
    token = str(opt("xraygun_token", "") or "")
    problem = token_problem(token)
    if problem is not None:                          # 줄바꿈 등은 http.client 가 머리 값 오류로 거부해 전송 스레드를 멈추게 함 (값은 문구에 넣지 않음)
        raise SettingsError(f"xraygun_token 값 ({problem}) → {TOKEN_FORMAT_NEED}")
    return ForwarderSettings(url=url, token=token, session=str(opt("xraygun_session", "auto") or "auto"),
                             body_limit=numbers["xraygun_body_limit"], mask_headers=bool(opt("xraygun_mask_headers", True)), mask_mode=mode,
                             batch_size=numbers["xraygun_batch_size"], batch_ms=numbers["xraygun_batch_ms"], queue=numbers["xraygun_queue"],
                             events=frozenset(events), insecure_env_proxy=bool(opt("xraygun_insecure_env_proxy", False)))


def _mitmproxy_version() -> str:
    return str(getattr(_mitm_version, "VERSION", "") or "unknown")


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


# ---------------------------------------------------------------------------- 문자열·이름 도우미

def _safe(text: str) -> str:
    """고립 서로게이트(surrogateescape 디코딩 잔재)를 제거해 항상 유효한 UTF-8 JSON 이 되게 한다."""
    return text.encode("utf-8", "replace").decode("utf-8")


def _masked(length: int) -> str:
    return f"<masked:{max(0, int(length))}>"


def _is_placeholder(value: str) -> bool:
    return _PLACEHOLDER_RX.fullmatch(value.strip()) is not None


def _name_tokens(name: str) -> set[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return {t for t in re.split(r"[^A-Za-z0-9가-힣]+|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", s.lower()) if t}


def _strong_name(name: str) -> bool:
    """헤더 이름이 자격증명을 뜻하는지 (x-user-password, x-session-key, x-api-secret 등)."""
    tokens = _name_tokens(name)
    if not tokens:
        return False
    if tokens & _NAME_STRONG or re.search(r"주민|계좌|비밀번호|패스워드|카드번호|인증토큰", name):
        return True
    if "pin" in tokens and not tokens & _PIN_UI:
        return True
    return any(base in tokens and tokens & mates for base, mates in _NAME_PAIRS.items())


def _header_needs_mask(name: str) -> bool:
    low = name.strip().lower()
    return low in _MASKED_HEADERS or _strong_name(low)


def _sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEY_RX.search(key) or _TOKEN_PARAM_RX.match(key))


# ---------------------------------------------------------------------------- JWT (파생 후 마스킹)

def _b64url_json(segment: str) -> dict[str, Any] | None:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _jwt_parts(token: str) -> tuple[dict[str, Any], dict[str, Any], list[str]] | None:
    """JWT 형태 문자열 → (헤더, 클레임, 구간 목록). 헤더·클레임이 JSON 객체가 아니면 None (JWT 아님 = 불투명 비밀값)."""
    segments = token.split(".")
    if len(segments) < 2:
        return None
    header, claims = _b64url_json(segments[0]), _b64url_json(segments[1])
    if header is None or claims is None:
        return None
    return header, claims, segments


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _derive_jwt(text: str, where: str, out: list[dict[str, Any]], limit: int = 10) -> None:
    """원문에서 JWT 를 찾아 서명값 없이 파생 정보만 out 에 추가: {where, alg, typ, kid, exp, iat, nbf, aud, age_hours, signed}."""
    if not text or "eyJ" not in text:
        return
    for m in _JWT_SCAN_RX.finditer(text):
        if len(out) >= limit:
            return
        parts = _jwt_parts(m.group(0))
        if parts is None:
            continue
        header, claims, segments = parts
        exp, iat, nbf = _number(claims.get("exp")), _number(claims.get("iat")), _number(claims.get("nbf"))
        aud = claims.get("aud")
        if isinstance(aud, list):
            aud = ",".join(str(a) for a in aud)
        out.append({"where": where, "alg": str(header.get("alg") or "") or None, "typ": header.get("typ"), "kid": header.get("kid"),
                    "exp": exp, "iat": iat, "nbf": nbf, "aud": str(aud)[:120] if aud is not None else None,
                    "age_hours": round((exp - iat) / 3600.0, 2) if exp is not None and iat is not None else None,
                    "signed": len(segments) > 2 and bool(segments[2])})


def _mask_jwt(token: str, mode: str) -> str:
    """JWT: full → <masked:N>, partial → 헤더.클레임.<masked:서명 길이> (서명 없는 토큰은 그대로). JWT 가 아니면 <masked:N>."""
    if _is_placeholder(token):
        return token
    parts = _jwt_parts(token)
    if parts is None or mode != "partial":
        return _masked(len(token))
    segments = parts[2]
    if len(segments) > 2 and segments[2]:
        return f"{segments[0]}.{segments[1]}.{_masked(len(segments[2]))}"
    return token


def _mask_secret_value(value: str, mode: str) -> str:
    """자격증명 자리의 값: JWT 는 _mask_jwt 규칙, 그 밖에는 <masked:N> (자리표시자는 유지)."""
    stripped = value.strip()
    if not stripped or _is_placeholder(stripped) or _PARTIAL_JWT_RX.fullmatch(stripped):
        return value
    if _JWT_RX.fullmatch(stripped):
        return _mask_jwt(stripped, mode)
    return _masked(len(value))


def _mask_jwts_in_text(text: str, mode: str) -> str:
    if "eyJ" not in text:
        return text

    def repl(m: re.Match[str]) -> str:
        token = m.group(0)
        if text[m.end():m.end() + 8] == "<masked:":       # 이미 partial 형태(서명 마스킹)로 가려진 토큰
            return token
        if _jwt_parts(token) is None:
            return token                                   # JWT 가 아닌 eyJ 문자열은 키 규칙에 맡긴다
        return _mask_jwt(token, mode)

    return _JWT_SCAN_RX.sub(repl, text)


# ---------------------------------------------------------------------------- 헤더·URL·본문 마스킹

def _mask_header_value(name: str, value: str, mode: str) -> str:
    low = name.strip().lower()
    if low in ("authorization", "proxy-authorization"):
        head, sep, rest = value.partition(" ")
        if sep and head.lower() in _AUTH_SCHEMES:
            rest = rest.strip()
            if not rest or _is_placeholder(rest):
                return value
            return f"{head} {_mask_secret_value(rest, mode) if head.lower() != 'basic' else _masked(len(rest))}"
        return _mask_secret_value(value, mode)
    if low == "set-cookie":
        first, sep, attrs = value.partition(";")
        key, eq, cookie_value = first.partition("=")
        if eq:
            return f"{key.strip()}={_mask_secret_value(cookie_value.strip(), mode)}{';' + attrs if sep else ''}"
        return _mask_secret_value(value, mode)
    if low == "cookie":
        parts: list[str] = []
        for piece in value.split(";"):
            piece = piece.strip()
            if not piece:
                continue
            key, eq, cookie_value = piece.partition("=")
            parts.append(f"{key.strip()}={_mask_secret_value(cookie_value.strip(), mode)}" if eq else _mask_secret_value(piece, mode))
        return "; ".join(parts)
    return _mask_secret_value(value, mode)


def _mask_header_urls(name: str, value: str, mode: str, token_params: list[str]) -> str:
    """헤더 값 안의 URL 마스킹: 절대 URL(scheme://…)마다 _mask_url, URL 헤더(Referer·Location 등)의 상대 참조는 _mask_path."""
    if "://" in value:
        return _URL_IN_TEXT_RX.sub(lambda m: _mask_url(m.group(0), mode, token_params), value)
    stripped = value.strip()
    if name.strip().lower() in _URL_HEADERS and stripped and (stripped.startswith(("/", "?")) or "?" in stripped or "#" in stripped):
        return _mask_path(stripped, mode, token_params)
    return value


def _mask_header_pairs(headers: list[list[str]], mode: str, enabled: bool = True, token_params: list[str] | None = None) -> list[list[str]]:
    """[이름, 값] 목록 (순서·중복 유지). 자격증명 헤더는 _mask_header_value, 그 밖의 헤더는 값 안의 JWT(_mask_jwts_in_text)와 URL
    (_mask_header_urls)을 가린다. token_params 를 주면 헤더 URL 의 토큰 쿼리 키를 모은다. enabled=False 또는 off 모드면 원문 사본
    (xraygun_mask_headers=false 는 서버 수집 단계에서 traffic.mask_mode 에 따라 처리)."""
    params = token_params if token_params is not None else []
    out: list[list[str]] = []
    for name, value in headers:
        if enabled and mode != "off":
            if _header_needs_mask(name):
                value = _mask_header_value(name, value, mode)
            else:
                value = _mask_header_urls(name, _mask_jwts_in_text(value, mode), mode, params)
        out.append([name, value])
    return out


def _mask_query(query: str, mode: str, token_params: list[str]) -> str:
    """원문 쿼리 문자열의 토큰 키·JWT 값만 <masked:N> 으로 바꾼다 (나머지 쌍의 인코딩은 그대로)."""
    if not query:
        return query
    pieces: list[str] = []
    for pair in query.split("&"):
        key_raw, eq, value_raw = pair.partition("=")
        if not eq:
            pieces.append(pair)
            continue
        key = urllib.parse.unquote_plus(key_raw)
        value = urllib.parse.unquote_plus(value_raw)
        if _TOKEN_PARAM_RX.match(key) or (_JWT_RX.fullmatch(value) and _jwt_parts(value) is not None):
            if key not in token_params:
                token_params.append(key)
            pieces.append(f"{key_raw}={_mask_secret_value(value, mode)}")
        else:
            pieces.append(pair)
    return "&".join(pieces)


def _mask_path_segments(path: str, mode: str) -> str:
    segments = path.split("/")
    out: list[str] = []
    for seg in segments:
        decoded = urllib.parse.unquote(seg)
        if _JWT_RX.fullmatch(decoded) and _jwt_parts(decoded) is not None:
            out.append(_mask_jwt(decoded, mode))
        elif _LONG_SEGMENT_RX.match(seg) and not _is_placeholder(seg):
            out.append(_masked(len(seg)))
        else:
            out.append(seg)
    return "/".join(out)


def _mask_fragment(fragment: str, mode: str, token_params: list[str]) -> str:
    """프래그먼트: key=value 모양(암시적 흐름 #access_token=…)이면 쿼리와 같은 규칙, 아니면 그대로."""
    return _mask_query(fragment, mode, token_params) if "=" in fragment else fragment


def _mask_path(path: str, mode: str, token_params: list[str]) -> str:
    """요청 경로(쿼리·프래그먼트 포함, origin-form 또는 상대 참조) 마스킹."""
    text = str(path or "")
    text, hash_mark, fragment = text.partition("#")
    base, qmark, query = text.partition("?")
    masked = _mask_path_segments(base, mode) + (qmark + _mask_query(query, mode, token_params) if qmark else "")
    return masked + (hash_mark + _mask_fragment(fragment, mode, token_params) if hash_mark else "")


def _mask_url(url: str, mode: str, token_params: list[str]) -> str:
    """절대 URL 마스킹: userinfo, 경로 구간, 쿼리."""
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return _masked(len(str(url or "")))
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _at, hostport = netloc.rpartition("@")
        if userinfo and not _is_placeholder(userinfo):
            netloc = f"{_masked(len(userinfo))}@{hostport}"
            if "userinfo" not in token_params:
                token_params.append("userinfo")
    path = _mask_path_segments(parts.path, mode)
    query = _mask_query(parts.query, mode, token_params)
    fragment = _mask_fragment(parts.fragment, mode, token_params)
    return urllib.parse.urlunsplit((parts.scheme, netloc, path, query, fragment))


def _looks_like_form(text: str, content_type: str) -> bool:
    if "x-www-form-urlencoded" in content_type.lower():
        return True
    sample = text[:512].strip()
    return "=" in sample and "{" not in sample and "<" not in sample and " " not in sample and "\n" not in sample


def _mask_json_lists(text: str, mode: str) -> str:
    """자격증명 키의 JSON 배열 값: 닫힐 때까지 중첩 배열과 객체 안의 값까지 가린다. 첫 원소가 객체인 레코드 목록은 안쪽 키를 따로 본다.
    개인정보 형식의 값은 서버가 가리면서 근거로 기록하도록 남긴다."""
    pieces: list[str] = []
    copied = at = 0
    while "[" in text and (m := _JSON_LIST_RX.search(text, at)):
        at = m.end()
        first = _JSON_TOKEN_RX.match(text, at)
        if first is None or first["open"] or first["close"] or first["name"] or not _sensitive_key(m["key"]):
            continue
        nesting, bare = ["["] * m["open"].count("["), 0
        for token in _JSON_TOKEN_RX.finditer(text, at):
            at = token.end()
            if token["open"]:
                nesting.append(token["open"])
            elif token["close"]:
                nesting.pop()
                if not nesting:
                    break
            elif not (token["name"] and nesting[-1] == "{"):
                raw = token["text"] or token["bare"]
                value = raw[1:].removesuffix('"') if token["text"] else raw
                if value and raw not in ("null", "true", "false") and not _is_placeholder(value) and not _PERSONAL_VALUE_RX.fullmatch(value):
                    pieces += [text[copied:token.start()], f'"{_mask_secret_value(value, mode)}"', token["name"] or ""]
                    copied = at
                bare += bool(token["bare"]) and raw not in ("null", "true", "false") and not _JSON_NUMBER_RX.fullmatch(raw)
                if bare >= _JSON_BARE_LIMIT:
                    break
    return "".join(pieces) + text[copied:]


def _mask_text(text: str, mode: str, content_type: str = "") -> str:
    """본문·WebSocket 텍스트: JWT → 자격증명 키의 JSON·폼·multipart·XML 값 순서로 가린다 (개인정보 패턴·마커는 서버 몫). off 는 원문."""
    if not text or mode == "off":
        return text
    text = _mask_jwts_in_text(text, mode)
    low_ct = content_type.lower()

    def json_repl(m: re.Match[str]) -> str:
        key, val = m.group("key"), m.group("val")
        if not _sensitive_key(key) or val in ("null", "true", "false"):
            return m.group(0)
        inner = val[1:-1] if val.startswith('"') else val
        if _is_placeholder(inner):
            return m.group(0)
        return f'"{key}"{m.group("sep")}"{_mask_secret_value(inner, mode)}"'

    if "{" in text or "[" in text:
        text = _JSON_SCALAR_RX.sub(json_repl, text)
        text = _mask_json_lists(text, mode)
    if _looks_like_form(text, content_type):
        def form_repl(m: re.Match[str]) -> str:
            key = urllib.parse.unquote_plus(m.group("key"))
            val = m.group("val")
            if _sensitive_key(key) and val and not _is_placeholder(val):
                return f"{m.group('key')}={_mask_secret_value(urllib.parse.unquote_plus(val), mode)}"
            return m.group(0)
        text = _FORM_PAIR_RX.sub(form_repl, text)
    if "multipart/" in low_ct or "Content-Disposition:" in text[:4096]:
        def part_repl(m: re.Match[str]) -> str:
            if _sensitive_key(m.group("key")) and m.group("val") and not _is_placeholder(m.group("val")):
                return m.group("head") + _mask_secret_value(m.group("val"), mode)
            return m.group(0)
        text = _MULTIPART_RX.sub(part_repl, text)
    if "xml" in low_ct or text.lstrip()[:1] == "<":
        def xml_repl(m: re.Match[str]) -> str:
            if _sensitive_key(m.group("key").rsplit(":", 1)[-1]) and m.group("val").strip() and not _is_placeholder(m.group("val")):
                return f"<{m.group('key')}{m.group('attrs') or ''}>{_mask_secret_value(m.group('val'), mode)}</{m.group('key')}>"
            return m.group(0)
        text = _XML_ELEMENT_RX.sub(xml_repl, text)
    return text


# ---------------------------------------------------------------------------- 본문 서술자

def _mostly_binary(data: bytes) -> bool:
    """mitmproxy.utils.strutils.is_mostly_bin 과 같은 휴리스틱 (앞 약 100바이트)."""
    if not data:
        return False
    s = data
    if len(s) > 100:
        for cut in range(100, min(104, len(s))):
            if (s[cut] >> 6) != 0b10:
                s = s[:cut]
                break
        else:
            s = s[:100]
    low = sum(b < 9 or 13 < b < 32 for b in s)
    high = sum(b > 126 for b in s)
    ascii_bytes = len(s) - low - high
    if ascii_bytes / len(s) > 0.7:
        return False
    if (ascii_bytes + high) / len(s) > 0.95:
        try:
            s.decode()
            return False
        except ValueError:
            pass
    return True


def _is_binary(data: bytes, content_type: str) -> bool:
    """Content-Type 우선 (is_mostly_bin 은 앞 100바이트만 보므로), 그다음 NUL 바이트, 텍스트 형식, 출력 가능 비율."""
    base = content_type.split(";", 1)[0].strip().lower()
    if base.startswith(_BINARY_CT_PREFIXES) or base in _BINARY_CT:
        return True
    head = data[:4096]
    if b"\x00" in head:
        utf16 = "utf-16" in content_type.lower() or head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
        return not utf16
    if base.startswith("text/") or base in _TEXT_CT or base.endswith(("+json", "+xml")):
        return False
    return _mostly_binary(data)


def _decode_text(data: bytes, content_type: str) -> str:
    """charset(Content-Type) → BOM → UTF-8 순서로 해석, 해석 불가 바이트는 대체 문자."""
    charset = None
    m = _CHARSET_RX.search(content_type or "")
    if m:
        try:
            charset = codecs.lookup(m.group(1)).name
        except LookupError:
            charset = None
    if charset is None:
        if data.startswith(codecs.BOM_UTF8):
            charset = "utf-8-sig"
        elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            charset = "utf-16"
        else:
            charset = "utf-8"
    try:
        return _safe(data.decode(charset, errors="replace"))
    except (LookupError, ValueError, TypeError):
        # codecs.lookup 은 통과하지만 errors="replace" 를 거부하는 코덱(idna·punycode 계열 UnicodeError): charset=idna 응답이 캡처를 피하지 못하게
        return _safe(data.decode("utf-8", errors="replace"))


def _cut_utf8(text: str, limit: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    return raw[:limit].decode("utf-8", errors="ignore")


def _body_descriptor(snap: dict[str, Any] | None, limit: int, mode: str, where: str, jwt_out: list[dict[str, Any]]) -> dict[str, Any]:
    """후크가 담은 본문 참조 → 전송용 본문 서술자 {present, size, decoded, sha256, content_type, truncated, encoding, text}.

    해제 상한을 넘은 압축 본문(snap.truncated)은 size=None(전체 크기 미상), sha256 은 후크가 계산한 전송 바이트 해시."""
    if snap is None:
        return {"present": False, "streamed": False, "size": 0}
    if snap.get("streamed"):
        return {"present": False, "streamed": True, "size": None}
    content: bytes = snap.get("content") or b""
    capped = bool(snap.get("truncated"))
    size: int | None = None if capped else int(snap.get("size") if snap.get("size") is not None else len(content))
    if size == 0 or (size is None and not content):
        return {"present": False, "streamed": False, "size": 0}
    ctype = str(snap.get("ctype") or "")
    desc: dict[str, Any] = {"present": True, "size": size, "decoded": bool(snap.get("decoded", True)),
                            "sha256": snap.get("sha256") or hashlib.sha256(content).hexdigest(), "content_type": _safe(ctype),
                            "truncated": capped or (size is not None and size > limit)}
    if _is_binary(content, ctype):
        desc["encoding"] = "base64"
        desc["text"] = base64.b64encode(content[:limit]).decode("ascii")
        return desc
    window = _decode_text(content[:limit + TEXT_SLACK], ctype)
    _derive_jwt(window, where, jwt_out)
    desc["encoding"] = "utf-8"
    desc["text"] = _cut_utf8(_mask_text(window, mode, ctype), limit)
    return desc


# ---------------------------------------------------------------------------- 후크 쪽 스냅숏 (참조만, 가벼운 작업)

def _cert(cert: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in ("cn", "altnames", "serial", "notbefore", "notafter", "issuer", "subject", "keyinfo"):
        try:
            value = getattr(cert, name)
        except Exception:  # noqa: BLE001 - 버전별 속성 차이
            continue
        out[name] = value if isinstance(value, (str, int, float, bool, type(None))) else _safe(str(value))
    try:
        out["fingerprint_sha256"] = cert.fingerprint().hex()
    except Exception:  # noqa: BLE001
        pass
    return out


def _mode_name(proxy_mode: Any) -> str | None:
    """ProxyMode → 모드 종류 이름 (regular | wireguard | transparent | upstream | reverse | socks5 | local | tun | dns).
    mitmproxy 의 type_name 이 없으면 full_spec 의 앞부분('wireguard:keys.json@51821' → wireguard)."""
    name = getattr(proxy_mode, "type_name", None)
    if not isinstance(name, str) or not name:
        spec = getattr(proxy_mode, "full_spec", None) or (proxy_mode if isinstance(proxy_mode, str) else "")
        name = re.split(r"[:@]", str(spec), maxsplit=1)[0]
    name = name.strip().lower()
    return name if re.fullmatch(r"[a-z0-9_-]{1,24}", name) else None


def _conn(c: Any) -> dict[str, Any] | None:
    """mitmproxy Connection → 스칼라 사전 (client/server 공통, Server 는 address·timestamp_tcp_setup, Client 는 proxy_mode 추가).

    Client 는 귀속용 필드 2개를 더한다 (없어도 서버가 받는 이전 형식과 호환): port = 클라이언트 소스 포트(peername[1], 기기 소켓 소유자 조회의
    조인 키), mode = 프록시 모드 종류(_mode_name, WireGuard 앱별 터널 피어 판정)."""
    if c is None:
        return None
    alpn = getattr(c, "alpn", None)
    d: dict[str, Any] = {
        "id": getattr(c, "id", None),
        "peername": list(c.peername) if getattr(c, "peername", None) else None,
        "sockname": list(c.sockname) if getattr(c, "sockname", None) else None,
        "transport": getattr(c, "transport_protocol", "tcp"),
        "tls": bool(getattr(c, "tls", False)),
        "tls_established": bool(getattr(c, "tls_established", False)),
        "tls_version": getattr(c, "tls_version", None),
        "cipher": getattr(c, "cipher", None),
        "sni": getattr(c, "sni", None),
        "alpn": alpn.decode("ascii", "replace") if isinstance(alpn, bytes) else alpn,
        "timestamp_start": getattr(c, "timestamp_start", None),
        "timestamp_tls_setup": getattr(c, "timestamp_tls_setup", None),
        "timestamp_end": getattr(c, "timestamp_end", None),
        "error": _safe(str(c.error)) if getattr(c, "error", None) else None,
    }
    is_client = type(c).__name__ == "Client" or getattr(c, "proxy_mode", None) is not None
    address = None if is_client else getattr(c, "address", None)    # Client.address 는 mitmproxy 12 에서 폐기 예정 (peername 과 동일)
    if address is not None:
        d["address"] = list(address)
    tcp_setup = getattr(c, "timestamp_tcp_setup", None)
    if tcp_setup is not None:
        d["timestamp_tcp_setup"] = tcp_setup
    proxy_mode = getattr(c, "proxy_mode", None)
    if proxy_mode is not None:
        d["proxy_mode"] = getattr(proxy_mode, "full_spec", None) or str(proxy_mode)
        d["mode"] = _mode_name(proxy_mode)
    if is_client:
        peer = getattr(c, "peername", None)
        port = peer[1] if isinstance(peer, (tuple, list)) and len(peer) > 1 else None
        d["port"] = port if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536 else None
    certs = getattr(c, "certificate_list", None)
    if certs:
        d["leaf_cert"] = _cert(certs[0])
        d["cert_chain_len"] = len(certs)
    return d


def _headers_list(headers: Any) -> list[list[str]]:
    if headers is None:
        return []
    try:
        items = headers.items(multi=True)
    except TypeError:
        items = headers.items()
    return [[_safe(str(k)), _safe(str(v))] for k, v in items]


def _codec(name: str) -> Any:
    """mitmproxy 가 쓰는 br·zstd 해제 모듈 (mitmproxy.net.encoding 의 brotli·zstd). 애드온은 mitmproxy 밖의 패키지를 직접 가져오지
    않는다 (표준 라이브러리 + mitmproxy). 없으면 None (해제하지 않고 원문 전송)."""
    try:
        from mitmproxy.net import encoding as mitm_encoding
    except ImportError:
        return None
    return getattr(mitm_encoding, name, None)


def _inflate(data: bytes, encoding: str, cap: int) -> tuple[bytes, bool, bool]:
    """Content-Encoding 해제를 출력 cap 바이트 안에서만 수행 → (바이트, 해제 여부, 완전 해제 여부).

    gzip·deflate 는 zlib.decompressobj(max_length), br 은 brotli output_buffer_limit, zstd 는 ZstdDecompressor(max_length). 해석 불가·
    모듈 없음·손상 스트림은 (원문, False, True). msg.content 는 상한 없이 전체를 해제하므로 쓰지 않는다 (압축 폭탄 → 프록시 정지·OOM)."""
    enc = str(encoding or "").strip().lower()
    cap = max(1, int(cap))
    if not data or enc in ("", "identity"):
        return data, True, True

    def finish(out: bytes, eof: bool) -> tuple[bytes, bool, bool]:
        if eof:
            return out[:cap], True, len(out) <= cap
        if len(out) >= cap:
            return out[:cap], True, False
        return data, False, True

    if enc in ("gzip", "x-gzip", "deflate"):
        for wbits in ((16 + zlib.MAX_WBITS,) if enc != "deflate" else (zlib.MAX_WBITS, -zlib.MAX_WBITS)):
            d = zlib.decompressobj(wbits)
            try:
                out = d.decompress(data, cap)
            except zlib.error:
                continue
            return finish(out, d.eof)
        return data, False, True
    if enc == "br":
        module = _codec("brotli")
        if module is None:
            return data, False, True
        try:
            d = module.Decompressor()
            out = d.process(data, output_buffer_limit=cap)
        except Exception:  # noqa: BLE001 - 구버전(output_buffer_limit 미지원 TypeError)·brotli.error
            return data, False, True
        return finish(out, d.is_finished())
    if enc == "zstd":
        module = _codec("zstd")
        if module is None:
            return data, False, True
        try:
            d = module.ZstdDecompressor()
            out = d.decompress(data, max_length=cap)
        except Exception:  # noqa: BLE001 - ZstdError
            return data, False, True
        return finish(out, bool(getattr(d, "eof", False)))
    return data, False, True


def _capture_body(msg: Any, limit: int) -> dict[str, Any] | None:
    """본문 참조: Content-Encoding 해제는 여기서 출력 상한(limit + TEXT_SLACK) 안에서만, 해시·텍스트 처리는 작업 스레드에서.

    큰 원문 본문은 해시 후 앞부분만 보관한다. 해제 상한을 넘는 압축 본문은 앞부분 + truncated, sha256 은 전송 바이트 해시."""
    if msg is None:
        return None
    raw = getattr(msg, "raw_content", None)
    if raw is None:
        return {"streamed": True}
    raw = bytes(raw)
    headers = getattr(msg, "headers", None)
    ctype = headers.get("content-type", "") if headers is not None else ""
    encoding = headers.get("content-encoding", "") if headers is not None else ""
    content, decoded, complete = _inflate(raw, encoding, max(0, int(limit)) + TEXT_SLACK)
    if decoded and not complete:
        return {"content": content, "decoded": True, "ctype": ctype, "size": None, "truncated": True,
                "sha256": hashlib.sha256(raw).hexdigest()}
    snap: dict[str, Any] = {"content": content, "decoded": decoded, "ctype": ctype, "size": len(content), "sha256": None}
    if len(content) > HOOK_SLICE_OVER:
        snap["sha256"] = hashlib.sha256(content).hexdigest()
        snap["content"] = bytes(content[:limit + TEXT_SLACK])
    return snap


def _tls_record(data: Any) -> bool:
    """TLS 핸드셰이크 레코드 머리(0x16 0x03 0x00..0x04)인지: --ignore-hosts 통과 연결(TCPLayer, client.tls=False)의 암호문 판별."""
    head = bytes(data or b"")[:3]
    return len(head) == 3 and head[0] == 0x16 and head[1] == 0x03 and head[2] <= 0x04


def _small_metadata(meta: Any) -> dict[str, str]:
    if not isinstance(meta, dict):
        return {}
    return {str(k)[:40]: _safe(str(v))[:200] for k, v in list(meta.items())[:10]}


def _snapshot_http(flow: Any, event: str, limit: int) -> dict[str, Any]:
    req = flow.request
    resp = flow.response
    snap: dict[str, Any] = {
        "kind": "http", "event": event, "flow_id": flow.id, "flow_type": getattr(flow, "type", "http"), "live": bool(getattr(flow, "live", False)),
        "is_replay": getattr(flow, "is_replay", None), "marked": str(getattr(flow, "marked", "") or ""),
        "comment": _safe(str(getattr(flow, "comment", "") or ""))[:200], "metadata": _small_metadata(getattr(flow, "metadata", None)),
        "timestamp_created": getattr(flow, "timestamp_created", None),
        "client": _conn(flow.client_conn), "server": _conn(flow.server_conn),
        "request": {"method": req.method, "scheme": req.scheme, "host": req.host, "pretty_host": req.pretty_host, "host_header": req.host_header,
                    "port": req.port, "path": req.path, "url": req.url, "pretty_url": req.pretty_url, "http_version": req.http_version,
                    "headers": _headers_list(req.headers), "timestamp_start": req.timestamp_start, "timestamp_end": req.timestamp_end,
                    "body": _capture_body(req, limit)},
        "response": None, "error": None, "websocket": None,
    }
    if resp is not None:
        snap["response"] = {"status_code": resp.status_code, "reason": _safe(str(resp.reason or "")), "http_version": resp.http_version,
                            "headers": _headers_list(resp.headers), "timestamp_start": resp.timestamp_start,
                            "timestamp_end": resp.timestamp_end, "body": _capture_body(resp, limit)}
    if flow.error is not None:
        snap["error"] = {"msg": _safe(str(flow.error.msg)), "timestamp": flow.error.timestamp}
    ws = getattr(flow, "websocket", None)
    if ws is not None:
        snap["websocket"] = {"messages": len(ws.messages), "closed_by_client": ws.closed_by_client, "close_code": ws.close_code,
                             "close_reason": _safe(str(ws.close_reason)) if ws.close_reason is not None else None,
                             "timestamp_end": ws.timestamp_end}
    return snap


def _snapshot_ws_message(message: Any, limit: int) -> dict[str, Any]:
    content = bytes(message.content or b"")
    type_name = getattr(getattr(message, "type", None), "name", None) or ("TEXT" if getattr(message, "is_text", False) else "BINARY")
    return {"from_client": bool(message.from_client), "type": str(type_name).upper(), "timestamp": message.timestamp,
            "size": len(content), "injected": bool(getattr(message, "injected", False)), "dropped": bool(getattr(message, "dropped", False)),
            "content": content[:limit + TEXT_SLACK]}


def _snap_bytes(snap: dict[str, Any]) -> int:
    total = 0
    for side in ("request", "response"):
        part = snap.get(side)
        if isinstance(part, dict) and isinstance(part.get("body"), dict):
            total += len(part["body"].get("content") or b"")
    message = snap.get("ws_message")
    if isinstance(message, dict):
        total += len(message.get("content") or b"")
    return total


# ---------------------------------------------------------------------------- 작업 스레드 쪽 정규화

def build_event(snap: dict[str, Any], settings: ForwarderSettings, *, source: dict[str, Any] | None = None) -> dict[str, Any]:
    """후크 스냅숏 → xraygun.flow/1 이벤트 사전 (파생 정보 추출 후 마스킹, off 는 원문 전송에 파생 정보는 full 과 같음). 이미 완성된
    이벤트(kind=event)는 공통 필드만 채운다."""
    cfg = snap.get("cfg") or {}
    session = cfg.get("session", settings.session)
    if snap.get("kind") == "event":
        evt = {"schema": SCHEMA, **snap["event"]}
        evt.setdefault("session", session)
        evt.setdefault("source", source or {"tool": "mitmproxy", "version": _mitmproxy_version()})
        return evt
    mode = cfg.get("mode", settings.mask_mode)
    limit = int(cfg.get("limit", settings.body_limit))
    mask_headers = bool(cfg.get("mask_headers", settings.mask_headers))
    jwt: list[dict[str, Any]] = []
    token_params: list[str] = []
    req = snap["request"]
    for name, value in req["headers"]:
        if "eyJ" in value:
            low = name.lower()
            _derive_jwt(value, low if low in ("authorization", "cookie") else f"header:{low}", jwt)
    raw_target = (req.get("path") or "/", req.get("url") or "", req.get("pretty_url") or req.get("url") or "")
    path = _mask_path(raw_target[0], mode, token_params)
    url = _mask_url(raw_target[1], mode, token_params)
    pretty_url = _mask_url(raw_target[2], mode, token_params)
    if mode == "off":                                  # 위 호출에서 토큰 쿼리 키만 쓰고 값은 원문
        path, url, pretty_url = raw_target
    _base, _q, query_raw = (req.get("path") or "").partition("?")
    public_keys: list[str] = []
    for _k, value in urllib.parse.parse_qsl(query_raw, keep_blank_values=True):
        if "eyJ" in value:
            _derive_jwt(value, "query", jwt)
        if _TOKEN_PARAM_RX.match(_k) and _PUBLIC_KEY_RX.match(value.strip()) and _k not in public_keys:
            public_keys.append(_k)
    masked_query = path.partition("?")[2]
    request = {
        "method": req.get("method"), "scheme": req.get("scheme"), "host": req.get("host"), "pretty_host": req.get("pretty_host"),
        "host_header": req.get("host_header"), "port": req.get("port"), "path": path, "url": url, "pretty_url": pretty_url,
        "http_version": req.get("http_version"), "headers": _mask_header_pairs(req["headers"], mode, mask_headers),
        "query": [[k, v] for k, v in urllib.parse.parse_qsl(masked_query, keep_blank_values=True)],
        "timestamp_start": req.get("timestamp_start"), "timestamp_end": req.get("timestamp_end"),
        "body": _body_descriptor(req.get("body"), limit, mode, "request_body", jwt),
    }
    response = None
    resp = snap.get("response")
    if isinstance(resp, dict):
        for name, value in resp["headers"]:
            if "eyJ" in value:
                low = name.lower()
                _derive_jwt(value, low if low == "set-cookie" else f"header:{low}", jwt)
        response = {"status_code": resp.get("status_code"), "reason": resp.get("reason"), "http_version": resp.get("http_version"),
                    "headers": _mask_header_pairs(resp["headers"], mode, mask_headers),
                    "timestamp_start": resp.get("timestamp_start"), "timestamp_end": resp.get("timestamp_end"),
                    "body": _body_descriptor(resp.get("body"), limit, mode, "response_body", jwt)}
    evt: dict[str, Any] = {
        "schema": SCHEMA, "event": snap["event"], "session": session,
        "source": source or {"tool": "mitmproxy", "version": _mitmproxy_version()},
        "flow_id": snap.get("flow_id"), "flow_type": snap.get("flow_type") or "http", "live": snap.get("live"),
        "is_replay": snap.get("is_replay"), "marked": snap.get("marked"), "comment": snap.get("comment"), "metadata": snap.get("metadata") or {},
        "timestamp_created": snap.get("timestamp_created"), "client": snap.get("client"), "server": snap.get("server"),
        "request": request, "response": response, "error": snap.get("error"), "websocket": snap.get("websocket"),
    }
    message = snap.get("ws_message")
    if isinstance(message, dict):
        content: bytes = message.get("content") or b""
        size = int(message.get("size") or 0)
        if message.get("type") == "TEXT":
            window = _safe(content.decode("utf-8", errors="replace"))
            _derive_jwt(window, "websocket", jwt)
            text, encoding = _cut_utf8(_mask_text(window, mode), limit), "utf-8"
        else:
            text, encoding = base64.b64encode(content[:limit]).decode("ascii"), "base64"
        evt["websocket_message"] = {"from_client": message.get("from_client"), "type": message.get("type"), "timestamp": message.get("timestamp"),
                                    "size": size, "injected": message.get("injected"), "dropped": message.get("dropped"), "text": text,
                                    "encoding": encoding, "truncated": size > limit}
    evt["derived"] = {"mask_mode": mode, "jwt": jwt, "token_params": token_params}
    if public_keys:
        evt["derived"]["public_key_params"] = public_keys
    return evt


def encode_batch(events: list[dict[str, Any]], token: str = "", version: str | None = None) -> tuple[bytes, dict[str, str]]:
    """배치 본문과 헤더: 8 KiB 초과 시 gzip, Content-Length 는 항상 포함 (서버는 청크 전송을 411 로 거부)."""
    payload = json.dumps({"schema": SCHEMA, "events": events}, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8", "replace")
    headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": f"{USER_AGENT_PREFIX}/{version or _mitmproxy_version()}"}
    if len(payload) > GZIP_OVER:
        payload = gzip.compress(payload, compresslevel=6)
        headers["Content-Encoding"] = "gzip"
    headers["Content-Length"] = str(len(payload))
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return payload, headers


def _strip_bodies(evt: dict[str, Any]) -> dict[str, Any]:
    """전송 상한을 넘는 단일 이벤트: 본문 텍스트를 비우고 truncated 표시 (크기·해시는 유지)."""
    out = json.loads(json.dumps(evt, default=str))
    for side in ("request", "response"):
        part = out.get(side)
        if isinstance(part, dict) and isinstance(part.get("body"), dict) and part["body"].get("text"):
            part["body"]["text"] = ""
            part["body"]["truncated"] = True
    message = out.get("websocket_message")
    if isinstance(message, dict) and message.get("text"):
        message["text"] = ""
        message["truncated"] = True
    return out


def _detail(body: bytes) -> str:
    try:
        value = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return body.decode("utf-8", "replace").strip()[:200]
    if isinstance(value, dict) and value.get("detail") is not None:
        return str(value["detail"])[:200]
    return ""


def _milestone(n: int) -> bool:
    """1, 10, 100, 1000 ... 번째에만 기록 (반복 로그 억제)."""
    return n > 0 and (n == 1 or (n % 10 == 0 and str(n).rstrip("0") == "1"))


def _event_bytes(evt: dict[str, Any]) -> int:
    """보존 대기열 용량 계산용 이벤트 크기 근사 (본문 텍스트 길이 + 고정분)."""
    total = 512
    for side in ("request", "response"):
        part = evt.get(side)
        if isinstance(part, dict) and isinstance(part.get("body"), dict):
            total += len(str(part["body"].get("text") or ""))
    message = evt.get("websocket_message")
    if isinstance(message, dict):
        total += len(str(message.get("text") or ""))
    return total


class XraygunForwarder:
    """mitmproxy 애드온. 후크는 참조만 담아 큐에 넣고, 전용 스레드가 정규화·마스킹(xraygun_mask_mode)·배치·전송을 맡는다.

    계수: sent (서버가 수락한 배치의 이벤트 수), failed (서버가 거부해 전송하지 못한 이벤트 수), dropped (큐 포화·용량 상한·정규화
    오류로 버린 이벤트 수), rejected (서버 응답 rejected 항목 수), posts (성공한 POST 수), held (연결 실패로 보존 중인 이벤트 수).

    연결 실패(status None)는 실패로 세지 않는다: 이벤트를 보존 대기열에 두고 retry_backoff 간격(기본 1→2→5→10→30초)으로 다시 보내며,
    xraygun_queue 건·QUEUE_BYTES_CAP 초과분만 폐기한다 (xraygun serve 재시작 사이의 트래픽 유실 방지, RD-02).
    """

    def __init__(self, settings: ForwarderSettings | None = None, *, sleep: Callable[[float], None] = time.sleep,
                 monotonic: Callable[[], float] = time.monotonic, retry_backoff: tuple[float, ...] = RETRY_BACKOFF_S) -> None:
        self.settings = settings or ForwarderSettings()
        self.sent = 0
        self.failed = 0
        self.dropped = 0
        self.rejected = 0
        self.posts = 0
        self._sleep = sleep
        self._monotonic = monotonic
        self._q: queue.Queue[Any] | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._queued_bytes = 0
        self._tls_seen: collections.OrderedDict[str, None] = collections.OrderedDict()
        self._batch_limit = self.settings.batch_size
        self._ok_streak = 0
        self._drain_deadline: float | None = None
        self._opener: urllib.request.OpenerDirector | None = None
        self._warned_remote = False
        self.last_error: str | None = None
        self._retry_backoff = tuple(float(x) for x in retry_backoff) or RETRY_BACKOFF_S
        self._backlog: list[dict[str, Any]] = []        # 연결 실패로 보존 중인 완성 이벤트 (오래된 것부터)
        self._held_bytes = 0
        self._outage = False
        self._retry_at = 0.0
        self._backoff_index = 0
        self._outage_dropped = 0
        self._hold_log_at = 10
        self._last_attempt = -1e9

    @property
    def held(self) -> int:
        """수집 서버 연결 실패로 보존 중인 이벤트 수 (재연결 시 순서대로 전송)."""
        return len(self._backlog)

    # ------------------------------------------------------------------ mitmproxy 수명 주기
    def load(self, loader: Any) -> None:
        loader.add_option("xraygun_url", str, DEFAULT_URL, "xraygun 플로우 수집 주소 (POST, xraygun.flow/1 배치)")
        loader.add_option("xraygun_token", str, "", "수집 Bearer 토큰 (비우면 환경 변수 XRAYGUN_INGEST_TOKEN, 명령줄 지정은 프로세스 목록에 노출)")
        loader.add_option("xraygun_session", str, "auto", "캡처 세션 id (auto: 서버의 활성 세션)")
        loader.add_option("xraygun_body_limit", int, 262144, "메시지별 전송 본문 상한 바이트 (전체 본문의 크기·SHA-256 은 항상 전송)")
        loader.add_option("xraygun_mask_headers", bool, True, "자격증명 헤더 값 마스킹 (xraygun_mask_mode 가 partial·full 일 때만 적용, false 이면 원문 전송)")
        loader.add_option("xraygun_mask_mode", str, "off", "전송값 off | partial | full (off: 원문, partial: JWT 헤더·클레임 유지·서명만 "
                          "마스킹, full: 비밀값 전체 마스킹)", choices=list(_MASK_MODES))
        loader.add_option("xraygun_batch_size", int, 20, "배치당 이벤트 수 (1 이상 500 이하)")
        loader.add_option("xraygun_batch_ms", int, 200, "배치 최대 대기 시간 ms")
        loader.add_option("xraygun_queue", int, 10000, "전송 대기열 상한 (초과 이벤트 폐기)")
        loader.add_option("xraygun_events", str, DEFAULT_EVENTS, "전송 이벤트 목록 (쉼표 구분)")
        loader.add_option("xraygun_insecure_env_proxy", bool, False, "수집 요청에 환경 변수 프록시(HTTP_PROXY·HTTPS_PROXY) 사용 (기본 미사용)")

    def configure(self, updated: set[str]) -> None:
        if _mitm_ctx is None or not any(name.startswith("xraygun_") for name in updated):
            return
        try:
            settings = settings_from_options(_mitm_ctx.options)
        except SettingsError as e:
            raise _mitm_exceptions.OptionsError(str(e)) from e
        if self._q is not None and settings.queue != self.settings.queue:
            log.warning("xraygun_queue 변경은 mitmdump 재시작 후 적용")
        self.apply_settings(settings)

    def apply_settings(self, settings: ForwarderSettings) -> None:
        """설정 교체 (전송 경로·배치 상한 갱신). 루프백 외 수집 주소는 1회 경고."""
        self.settings = settings
        self._batch_limit = settings.batch_size
        self._opener = None
        self._retry_at = 0.0                            # 주소·옵션 변경: 보존 이벤트는 다음 배치에서 바로 재시도
        host = urllib.parse.urlsplit(settings.url).hostname
        if not _is_loopback_host(host) and not self._warned_remote:
            self._warned_remote = True
            log.warning(f"수집 주소가 루프백 외 호스트({host}) → 수집 토큰 필수(traffic.allow_remote_ingest), 운영자 호스트의 ssh -L 터널 권장 "
                        "(xraygun 서버 포트의 adb reverse 금지)")

    def running(self) -> None:
        self.start()
        problem = token_problem(self.settings.resolved_token())
        if problem is not None:                          # 옵션 토큰은 설정 단계에서 거부되므로 환경 변수 값
            log.warning(f"환경 변수 {_TOKEN_ENV} 값 ({problem}) → {TOKEN_FORMAT_NEED}, 전송 배치는 실패로 계수")
        token = "설정" if self.settings.resolved_token() else "미설정"
        log.info(f"xraygun 전송 시작 → {self.settings.url} (세션 {self.settings.session}, 배치 {self.settings.batch_size}건·"
                 f"{self.settings.batch_ms}ms, 마스킹 {self.settings.mask_mode}, 토큰 {token})")

    def done(self) -> None:
        # mitmdump 종료 단계: 로그 처리기가 이미 닫혔으므로 요약은 표준 오류로 출력
        pending = self.stop(DRAIN_S)
        line = (f"xraygun 전송 종료: 전송 {self.sent}건, 실패 {self.failed}건, 폐기 {self.dropped}건, 서버 거부 {self.rejected}건"
                + (f", 미전송 {pending}건 (수집 서버 미연결 또는 종료 대기 {int(DRAIN_S)}초 초과 → mitmdump -w 저장 파일을 xraygun flows import 로 "
                   "가져오기)" if pending else ""))
        try:
            sys.stderr.write(line + "\n")
            sys.stderr.flush()
        except (OSError, ValueError):  # pragma: no cover - 표준 오류가 닫힌 환경
            pass

    # ------------------------------------------------------------------ 후크
    def response(self, flow: Any) -> None:
        self._submit_http(flow, "response")

    def error(self, flow: Any) -> None:
        self._submit_http(flow, "error")

    def websocket_message(self, flow: Any) -> None:
        if "websocket_message" not in self.settings.events or flow.websocket is None or not flow.websocket.messages:
            return
        try:
            snap = _snapshot_http(flow, "websocket_message", self.settings.body_limit)
            snap["ws_message"] = _snapshot_ws_message(flow.websocket.messages[-1], self.settings.body_limit)
        except Exception as e:  # noqa: BLE001 - 후크 예외는 프록시 처리에 영향을 주지 않게 흡수
            self._count_drop(f"플로우 정규화 오류 → 이벤트 폐기: {type(e).__name__}: {e}")
            return
        self._enqueue(snap)

    def tls_failed_client(self, data: Any) -> None:
        if "tls_failed_client" not in self.settings.events:
            return
        conn = data.conn
        now = time.time()
        context = getattr(data, "context", None)
        self._enqueue({"kind": "event", "event": {
            "event": "tls_failed_client", "timestamp": now, "client": _conn(getattr(context, "client", None) or conn),
            "server": _conn(getattr(context, "server", None)), "sni": getattr(conn, "sni", None),
            "error": {"msg": _safe(str(conn.error)), "timestamp": now} if getattr(conn, "error", None) else None}})

    def tls_established_client(self, data: Any) -> None:
        if "tls_established_client" not in self.settings.events:
            return
        conn = data.conn
        conn_id = str(getattr(conn, "id", "") or id(conn))
        with self._lock:
            if conn_id in self._tls_seen:
                return
            self._tls_seen[conn_id] = None
            while len(self._tls_seen) > TLS_SEEN_MAX:
                self._tls_seen.popitem(last=False)
        context = getattr(data, "context", None)
        self._enqueue({"kind": "event", "event": {
            "event": "tls_established_client", "timestamp": getattr(conn, "timestamp_tls_setup", None) or time.time(),
            "client": _conn(getattr(context, "client", None) or conn), "server": _conn(getattr(context, "server", None))}})

    def tcp_end(self, flow: Any) -> None:
        self._submit_tcp(flow, "tcp_end")

    def tcp_error(self, flow: Any) -> None:
        self._submit_tcp(flow, "tcp_error")

    def _submit_http(self, flow: Any, event: str) -> None:
        if event not in self.settings.events:
            return
        try:
            snap = _snapshot_http(flow, event, self.settings.body_limit)
        except Exception as e:  # noqa: BLE001
            self._count_drop(f"플로우 정규화 오류 → 이벤트 폐기: {type(e).__name__}: {e}")
            return
        self._enqueue(snap)

    def _submit_tcp(self, flow: Any, event: str) -> None:
        if event not in self.settings.events:
            return
        messages = list(getattr(flow, "messages", None) or [])
        error = getattr(flow, "error", None)
        last_ts = max((m.timestamp for m in messages if getattr(m, "timestamp", None)), default=None)
        client = getattr(flow, "client_conn", None)
        evt: dict[str, Any] = {
            "event": "tcp_error" if event == "tcp_error" or error is not None else "tcp_end", "flow_id": flow.id, "flow_type": "tcp",
            "live": bool(getattr(flow, "live", False)), "timestamp": getattr(flow, "timestamp_created", None) or time.time(),
            "timestamp_end": last_ts or getattr(client, "timestamp_end", None), "client": _conn(client),
            "server": _conn(getattr(flow, "server_conn", None)), "messages": len(messages),
            "bytes_client": sum(len(m.content or b"") for m in messages if m.from_client),
            "bytes_server": sum(len(m.content or b"") for m in messages if not m.from_client),
        }
        first_client = next((m for m in messages if m.from_client), None)
        if first_client is not None and _tls_record(first_client.content):
            evt["payload_tls"] = True                   # TLS 통과(ignore_hosts + show_ignored_hosts): 내용은 TLS 암호문 → 평문 아님
        if error is not None:
            evt["error"] = {"msg": _safe(str(error.msg)), "timestamp": error.timestamp}
        self._enqueue({"kind": "event", "event": evt})

    # ------------------------------------------------------------------ 큐
    def start(self) -> None:
        """작업 스레드 시작 (여러 번 불러도 한 번만)."""
        with self._lock:
            if self._q is None:
                self._q = queue.Queue(maxsize=self.settings.queue)
            if self._thread is None or not self._thread.is_alive():
                self._drain_deadline = None
                self._thread = threading.Thread(target=self._worker, name="xraygun-forwarder", daemon=True)
                self._thread.start()

    def stop(self, timeout: float = DRAIN_S) -> int:
        """남은 이벤트를 전송하고 작업 스레드를 멈춘다 (최대 timeout 초). 반환: 전송하지 못하고 남은 대기열 항목 수."""
        thread = self._thread
        if self._q is None:
            return 0
        self._drain_deadline = self._monotonic() + max(0.0, timeout)
        if thread is None or not thread.is_alive():
            return self._q.qsize() + len(self._backlog)
        try:
            self._q.put(_STOP, timeout=max(0.1, timeout))
        except queue.Full:
            pass
        thread.join(timeout=max(0.1, timeout))
        with self._lock:
            self._thread = None
        return self._q.qsize() + len(self._backlog)

    def enqueue_event(self, event: dict[str, Any]) -> bool:
        """완성된 이벤트 사전을 대기열에 넣는다 (schema·session·source 는 전송 시 채움). 반환: 대기열 수락 여부."""
        return self._enqueue({"kind": "event", "event": dict(event)})

    def _count_drop(self, reason: str) -> None:
        with self._lock:
            self.dropped += 1
            n = self.dropped
        if _milestone(n):
            log.warning(f"{reason} (누적 폐기 {n}건)")

    def _enqueue(self, item: dict[str, Any]) -> bool:
        if self._q is None:
            with self._lock:
                if self._q is None:
                    self._q = queue.Queue(maxsize=self.settings.queue)
        nbytes = _snap_bytes(item)
        with self._lock:
            if self._queued_bytes + self._held_bytes + nbytes > QUEUE_BYTES_CAP:
                over = True
            else:
                over = False
                self._queued_bytes += nbytes
        if over:
            self._count_drop("xraygun 전송 대기열 용량 상한(128MiB) 초과 → 이벤트 폐기 (수집 서버 응답 지연 확인)")
            return False
        item["_bytes"] = nbytes
        # 후크 시점의 설정을 담는다 (대기 중 옵션이 바뀌어도 이미 받은 이벤트의 마스킹 수준·세션은 그대로)
        item.setdefault("cfg", {"mode": self.settings.mask_mode, "limit": self.settings.body_limit,
                                "mask_headers": self.settings.mask_headers, "session": self.settings.session})
        try:
            self._q.put_nowait(item)
        except queue.Full:
            with self._lock:
                self._queued_bytes -= nbytes
            self._count_drop("xraygun 전송 대기열 포화 → 이벤트 폐기 (xraygun_queue·xraygun_batch_ms 조정 또는 수집 서버 확인)")
            return False
        return True

    def _release(self, item: dict[str, Any]) -> None:
        with self._lock:
            self._queued_bytes -= int(item.get("_bytes") or 0)

    # ------------------------------------------------------------------ 작업 스레드
    def _worker(self) -> None:
        q = self._q
        assert q is not None
        batch: list[dict[str, Any]] = []
        deadline = 0.0
        stopping = False
        while True:
            try:
                if stopping:
                    item = q.get_nowait()
                elif batch:
                    item = q.get(timeout=max(0.0, deadline - self._monotonic()))
                elif self._backlog:
                    item = q.get(timeout=max(0.05, self._retry_at - self._monotonic()))   # 보존 이벤트 재시도 시각까지만 대기
                else:
                    item = q.get()
            except queue.Empty:
                self._flush(batch)              # 배치 대기 시간 만료 또는 종료 단계의 잔여 항목 소진
                if stopping:
                    self._retry_backlog(final=True)      # 종료 전 마지막 재전송 (남으면 done() 이 미전송으로 보고)
                    return
                if self._backlog:
                    self._retry_backlog()
                continue
            if item is _STOP:
                stopping = True                 # 종료 신호 뒤에 남은 항목까지 전송 후 종료
                continue
            if not batch:
                deadline = self._monotonic() + self.settings.batch_ms / 1000.0
            self._add(item, batch)
            if len(batch) >= self._batch_limit:
                self._flush(batch)

    def _add(self, item: dict[str, Any], batch: list[dict[str, Any]]) -> None:
        self._release(item)
        try:
            batch.append(build_event(item, self.settings))
        except Exception as e:  # noqa: BLE001 - 한 건의 정규화 오류가 전달기를 멈추지 않게
            self._count_drop(f"플로우 정규화 오류 → 이벤트 폐기: {type(e).__name__}: {e}")

    def _flush(self, batch: list[dict[str, Any]]) -> None:
        if not batch:
            return
        events = list(batch)
        batch.clear()
        self._post_events(events)

    def _time_left(self) -> float | None:
        if self._drain_deadline is None:
            return None
        return self._drain_deadline - self._monotonic()

    def _post_events(self, events: list[dict[str, Any]], *, retrying: bool = False) -> None:
        """배치 전송: 상한 초과 본문은 미리 분할, 413·429 는 절반 분할, 그 밖의 일시 오류는 대기 후 재시도. 연결 실패(status None)는
        이벤트를 보존 대기열에 두고 간격을 늘려 재시도한다 (폐기는 대기열 상한 초과 시에만, RD-02). retrying 은 보존 이벤트 재전송 경로."""
        if not events:
            return
        if not retrying and self._backlog:
            now = self._monotonic()
            if self._outage and now < self._retry_at and now - self._last_attempt < RETRY_MIN_GAP_S:
                self._hold(events, quiet=True)          # 직전 시도 직후: 연결 시도 없이 보존 (순서 유지)
                return
            if not self._retry_backlog(force=True):     # 보존 이벤트가 먼저 (순서 유지); 여전히 실패면 이 배치도 보존
                self._hold(events, quiet=True)
                return
        token = self.settings.resolved_token()
        problem = token_problem(token)
        if problem is not None:                          # 환경 변수 토큰 형식 오류: 요청을 만들 수 없음 → 보내지 않고 실패 계수 (전송 스레드 유지)
            self.last_error = f"수집 토큰 형식 오류: 환경 변수 {_TOKEN_ENV} {problem}"
            self._on_failure(len(events), REQUEST_BUILD_FAILED, b"")
            return
        payload, headers = encode_batch(events, token)
        if len(payload) > POST_SOFT_LIMIT:
            if len(events) > 1:
                half = len(events) // 2
                self._post_events(events[:half], retrying=retrying)
                self._post_events(events[half:], retrying=retrying)
                return
            log.warning(f"단일 이벤트 전송 상한 초과 → 본문 텍스트 생략 후 전송 (flow {events[0].get('flow_id')})")
            events = [_strip_bodies(events[0])]
            payload, headers = encode_batch(events, token)
        status, body = self._send(payload, headers)
        if status is not None and 200 <= status < 300:
            self._on_success(events, body)
            return
        if status is None:
            self._hold(events)                          # 연결 실패: 폐기하지 않고 보존, 재시도 간격 증가
            return
        if status in (413, 429) and len(events) > 1:
            half = len(events) // 2
            self._batch_limit = max(1, min(self._batch_limit, half))
            self._ok_streak = 0
            log.warning(f"수집 상한 응답({status}) → 배치 분할 ({len(events)}건 → {half}+{len(events) - half}건)")
            self._post_events(events[:half], retrying=retrying)
            self._post_events(events[half:], retrying=retrying)
            return
        if status == 413:
            events = [_strip_bodies(events[0])]
            payload, headers = encode_batch(events, token)
            status, body = self._send(payload, headers)
            if status is not None and 200 <= status < 300:
                self._on_success(events, body)
                return
            if status is None:
                self._hold(events)
                return
        self._on_failure(len(events), status, body)

    def _hold(self, events: list[dict[str, Any]], *, quiet: bool = False) -> None:
        """연결 실패: 이벤트를 보존 대기열(최대 xraygun_queue 건, QUEUE_BYTES_CAP 바이트, 큐와 합산)에 넣는다. quiet=False 는 실패 1회로 보고
        재시도 간격을 늘리며 첫 실패를 경고한다; quiet=True 는 재시도 시각 전 들어온 배치를 시도 없이 보존한다. 상한 초과분만 폐기."""
        if not events:
            return
        dropped = 0
        with self._lock:
            for evt in events:
                nbytes = _event_bytes(evt)
                if len(self._backlog) >= self.settings.queue or self._queued_bytes + self._held_bytes + nbytes > QUEUE_BYTES_CAP:
                    dropped += 1
                    continue
                self._backlog.append(evt)
                self._held_bytes += nbytes
            held = len(self._backlog)
            self.dropped += dropped
            self._outage_dropped += dropped
            outage_dropped = self._outage_dropped
        if dropped and (outage_dropped == dropped or _milestone(outage_dropped)):
            log.warning(f"수집 서버 미연결 중 보존 대기열 상한 초과 → 이벤트 폐기 (이번 중단 폐기 {outage_dropped}건, xraygun_queue 조정 또는 "
                        "mitmdump -w 저장)")
        if self._outage and held >= self._hold_log_at:
            self._hold_log_at *= 10
            log.warning(f"수집 서버 미연결 지속 → 대기열 보존 {held}건 (상한 {self.settings.queue}건)")
        if quiet:
            return
        wait = self._retry_backoff[min(self._backoff_index, len(self._retry_backoff) - 1)]
        self._backoff_index += 1
        self._retry_at = self._monotonic() + wait
        if not self._outage:
            self._outage = True
            self._ok_streak = 0
            self._hold_log_at = 10
            log.warning(f"수집 서버 연결 실패({self.last_error}) → 대기열 보존 {held}건, 재연결 시 전송 (재시도 간격 {wait:g}초부터 최대 "
                        f"{max(self._retry_backoff):g}초) · xraygun serve 실행·xraygun_url 확인, 장시간 중단 대비 mitmdump -w 저장 권장")

    def _retry_backlog(self, *, final: bool = False, force: bool = False) -> bool:
        """보존 이벤트 재전송 (오래된 것부터, 배치 상한 단위) → 보존 대기열이 비면 True. 재시도 시각 전(final·force 아님)이거나 연결이 여전히
        실패하면 나머지를 보존한 채 False. force 는 새 배치 도착(최소 간격 경과) 시의 즉시 재시도, final 은 종료 단계: 시각과 무관하게 한 번 더
        시도하고 종료 대기 상한 안에서만 보낸다."""
        if not self._backlog:
            return True
        if not (final or force) and self._monotonic() < self._retry_at:
            return False
        with self._lock:
            pending = self._backlog
            self._backlog = []
            self._held_bytes = 0
        size = max(1, self._batch_limit)
        for start in range(0, len(pending), size):
            self._post_events(pending[start:start + size], retrying=True)
            rest = pending[start + size:]
            if self._backlog:                                   # 이 묶음이 다시 보존됨 = 연결 실패 지속 → 나머지도 보존 (순서 유지)
                self._hold(rest, quiet=True)
                return False
            left = self._time_left()
            if final and left is not None and left <= 0 and rest:
                self._hold(rest, quiet=True)
                return False
        return True

    def _send(self, payload: bytes, headers: dict[str, str]) -> tuple[int | None, bytes]:
        """한 배치 POST (최대 ATTEMPTS 회, 연결 실패 보존 중에는 1회). 반환: (최종 상태 코드 또는 None(연결 실패), 응답 본문)."""
        status: int | None = None
        body = b""
        attempts = 1 if self._outage else ATTEMPTS
        for attempt in range(attempts):
            left = self._time_left()
            if left is not None and left <= 0 and attempt > 0:
                break
            timeout = POST_TIMEOUT_S if left is None else max(0.5, min(POST_TIMEOUT_S, left))
            self._last_attempt = self._monotonic()
            try:
                request = urllib.request.Request(self.settings.url, data=payload, method="POST", headers=headers)
                with self._get_opener().open(request, timeout=timeout) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as e:
                status, body = e.code, e.read() if e.fp is not None else b""
                self.last_error = f"HTTP {e.code} {_detail(body)}".strip()
                if status not in (408, 425, 429, 500, 502, 503, 504):
                    return status, body
            except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
                status, body = None, b""
                self.last_error = f"{type(e).__name__}: {getattr(e, 'reason', e)}"
            except ValueError as e:                     # 머리 값·주소를 요청으로 만들 수 없음: 재시도해도 같음, 문구에 머리 값(토큰)이 들어 있어 이름만 기록
                self.last_error = type(e).__name__
                return REQUEST_BUILD_FAILED, b""
            if attempt + 1 < attempts:
                wait = BACKOFF_S[min(attempt, len(BACKOFF_S) - 1)]
                left = self._time_left()
                if left is not None:
                    wait = min(wait, max(0.0, left))
                if wait > 0:
                    self._sleep(wait)
        return status, body

    def _get_opener(self) -> urllib.request.OpenerDirector:
        if self._opener is None:
            # 기본: 환경 변수 프록시 무시 (기기 실험실의 HTTPS_PROXY 가 수집 요청을 가로채지 않게)
            handlers = [] if self.settings.insecure_env_proxy else [urllib.request.ProxyHandler({})]
            self._opener = urllib.request.build_opener(*handlers)
        return self._opener

    def _on_success(self, events: list[dict[str, Any]], body: bytes) -> None:
        rejected = 0
        try:
            reply = json.loads(body.decode("utf-8", "replace")) if body else {}
            if isinstance(reply, dict) and isinstance(reply.get("rejected"), list):
                rejected = len(reply["rejected"])
        except ValueError:
            reply = {}
        with self._lock:
            self.sent += len(events)
            self.rejected += rejected
            self.posts += 1
        if self._outage:
            self._outage = False
            self._backoff_index = 0
            self._outage_dropped = 0
            log.info(f"수집 서버 재연결 → 보존 이벤트 전송 재개 (남은 보존 {len(self._backlog)}건)")
        if rejected and _milestone(self.rejected):
            log.warning(f"서버 거부 이벤트 누적 {self.rejected}건 (예: {str(reply.get('rejected')[0])[:120]})")
        self._ok_streak += 1
        if self._batch_limit < self.settings.batch_size and self._ok_streak >= 20:
            self._batch_limit = min(self.settings.batch_size, self._batch_limit * 2)
            self._ok_streak = 0

    def _on_failure(self, count: int, status: int | None, body: bytes) -> None:
        with self._lock:
            self.failed += count
            failed = self.failed
        self._ok_streak = 0
        self._outage = False                             # 서버가 응답함: 연결 중단 상태 종료 (보존 이벤트는 다음 배치·주기에 재시도)
        detail = _detail(body)
        if status == 401:
            reason = f"수집 토큰 불일치(401) → xraygun_token 또는 환경 변수 {_TOKEN_ENV} 확인"
        elif status == 403:
            reason = f"수집 거부(403): {detail or '루프백 외 피어'} → 운영자 호스트의 ssh -L 터널 또는 traffic.allow_remote_ingest 확인 (서버 포트 adb reverse 금지)"
        elif status == 404:
            reason = "수집 경로 없음(404) → 트래픽 분석 비활성(traffic.enabled) 또는 xraygun_url 경로 확인"
        elif status is None:
            reason = f"연결 실패({self.last_error}) → xraygun serve 실행·xraygun_url 확인"
        elif status == REQUEST_BUILD_FAILED:
            reason = f"전송 요청 작성 실패({self.last_error}) → 수집 주소·토큰 형식 확인"
        else:
            reason = f"HTTP {status}{(': ' + detail) if detail else ''}"
        if _milestone(failed) or failed == count:
            log.warning(f"xraygun 전송 실패 누적 {failed}건: {reason}")


addons = [XraygunForwarder()]


# ---------------------------------------------------------------------------- 자체 시험 (python -m xraygun.proxy_addon --selftest)

class _Sink:
    """자체 시험용 수집 서버 (127.0.0.1): POST 본문·헤더를 기록하고 모드별로 413/429 를 흉내 낸다."""

    def __init__(self, port: int = 0) -> None:
        self.records: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.reject_over: int | None = None     # 이벤트 수가 이보다 많은 배치에 413
        self.busy_first = 0                     # 처음 N 번의 POST 에 429
        sink = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                declared = self.headers.get("Content-Length")
                raw = self.rfile.read(int(declared or 0))
                data = gzip.decompress(raw) if self.headers.get("Content-Encoding") == "gzip" else raw
                doc = json.loads(data.decode("utf-8"))
                events = doc.get("events") or []
                record = {"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "raw_len": len(raw),
                          "declared": declared, "doc": doc, "events": events, "status": 200}
                with sink.lock:
                    if sink.busy_first > 0:
                        sink.busy_first -= 1
                        record["status"] = 429
                    elif sink.reject_over is not None and len(events) > sink.reject_over:
                        record["status"] = 413
                    sink.records.append(record)
                if record["status"] != 200:
                    self._reply(record["status"], {"detail": "selftest"})
                    return
                rejected = [{"index": i, "reason": "selftest"} for i, e in enumerate(events) if e.get("comment") == "reject-me"]
                self._reply(200, {"ok": True, "accepted": len(events) - len(rejected), "rejected": rejected, "session": "cap-selftest"})

            def _reply(self, code: int, obj: dict[str, Any]) -> None:
                payload = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args: Any) -> None:
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/api/flows"
        self.thread = threading.Thread(target=self.server.serve_forever, name="xraygun-selftest-sink", daemon=True)
        self.thread.start()

    def accepted(self) -> list[dict[str, Any]]:
        with self.lock:
            return [e for r in self.records if r["status"] == 200 for e in r["events"]]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


async def _wait_for(predicate: Callable[[], bool], seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return predicate()


def _jwt(claims: dict[str, Any], *, alg: str = "HS256", signature: str = "c2lnbmF0dXJlLXZhbHVlLTAxMjM0NTY3ODk") -> str:
    def seg(obj: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
    return f"{seg({'alg': alg, 'typ': 'JWT'})}.{seg(claims)}.{signature}"


async def _selftest_cases(sink: _Sink, results: list[str]) -> XraygunForwarder:
    from mitmproxy import hooks, tls
    from mitmproxy.proxy import context as pctx
    from mitmproxy.test import taddons, tflow

    def check(name: str, condition: bool, detail: str = "") -> None:
        if not condition:
            raise AssertionError(f"{name} 실패{(': ' + detail) if detail else ''}")
        results.append(name)

    addon = XraygunForwarder(sleep=lambda seconds: time.sleep(min(seconds, 0.02)))     # 재시도 대기는 짧게 (판정과 무관)
    os.environ.pop(_TOKEN_ENV, None)
    with taddons.context(addon) as tctx:
        check("기본 전송값 원문", addon.settings.mask_mode == "off", addon.settings.mask_mode)
        tctx.configure(addon, xraygun_url=sink.url, xraygun_session="selftest", xraygun_body_limit=48, xraygun_batch_size=4,
                       xraygun_batch_ms=30, xraygun_token="selftest-token-0123456789", xraygun_mask_mode="full")
        check("옵션 등록·검증", addon.settings.url == sink.url and addon.settings.batch_size == 4 and addon.settings.body_limit == 48)
        try:
            tctx.configure(addon, xraygun_batch_size=0)
            check("옵션 범위 검증", False, "batch_size=0 수락")
        except Exception as e:  # noqa: BLE001 - OptionsError 확인
            check("옵션 범위 검증", "xraygun_batch_size" in str(e), str(e))
        await tctx.master.addons.invoke_addon(addon, hooks.RunningHook())

        # (1) 헤더·쿼리·폼·JSON 마스킹, 중복 헤더, 본문 절단
        f = tflow.tflow(resp=True)
        f.request.scheme, f.request.host, f.request.port, f.request.method = "https", "api.example.test", 443, "POST"
        f.request.path = "/v1/login?lang=ko&access_token=abcdef0123456789&dup=1&dup=2"
        f.request.headers["authorization"] = "Bearer opaque-secret-value-0123456789"
        f.request.headers["cookie"] = "sid=s3cr3t-cookie; theme=dark"
        f.request.headers["x-api-key"] = "AKIA-SECRET-KEY-123"
        f.request.headers["x-session-key"] = "session-key-secret"
        f.request.headers.add("x-dup", "1")
        f.request.headers.add("x-dup", "2")
        f.request.headers["content-type"] = "application/x-www-form-urlencoded"
        f.request.content = b"user=alice&password=hunter2"
        f.response.headers["content-type"] = "application/json"
        f.response.headers["set-cookie"] = "sid=0123456789abcdef; Path=/; HttpOnly; Secure"
        f.response.content = b'{"token":"opaque-token-value-0123456789","k":"v"}' + b"x" * 100
        await tctx.cycle(addon, f)
        check("헤더 마스킹 대기", await _wait_for(lambda: any(e.get("flow_id") == f.id for e in sink.accepted())))
        evt = next(e for e in sink.accepted() if e.get("flow_id") == f.id)
        hdrs = {k.lower(): v for k, v in evt["request"]["headers"]}
        check("Authorization 스킴 유지·비밀값 마스킹", hdrs["authorization"] == "Bearer <masked:30>", hdrs["authorization"])
        check("Cookie 값 마스킹", hdrs["cookie"] == "sid=<masked:13>; theme=<masked:4>", hdrs["cookie"])
        check("자격증명 이름 헤더 마스킹", hdrs["x-api-key"] == "<masked:19>" and hdrs["x-session-key"] == "<masked:18>")
        check("중복 헤더 순서 유지", [v for k, v in evt["request"]["headers"] if k == "x-dup"] == ["1", "2"])
        check("쿼리 토큰 마스킹", "access_token=<masked:16>" in evt["request"]["path"] and "lang=ko" in evt["request"]["path"]
              and "abcdef0123456789" not in evt["request"]["url"] and ["access_token", "<masked:16>"] in evt["request"]["query"])
        check("파생 토큰 키", evt["derived"]["token_params"] == ["access_token"], str(evt["derived"]))
        check("폼 본문 마스킹", evt["request"]["body"]["text"] == "user=alice&password=<masked:7>", evt["request"]["body"]["text"])
        resp_headers = {k.lower(): v for k, v in evt["response"]["headers"]}
        check("Set-Cookie 속성 유지", resp_headers["set-cookie"] == "sid=<masked:16>; Path=/; HttpOnly; Secure", resp_headers["set-cookie"])
        body = evt["response"]["body"]
        check("본문 절단", body["truncated"] is True and len(body["text"].encode()) <= 48 and body["size"] == len(f.response.content), str(body))
        check("절단 전 마스킹", body["text"].startswith('{"token":"<masked:') and "opaque-token" not in body["text"], body["text"])
        raw = json.dumps(evt)
        check("원문 비밀값 미전송", not any(s in raw for s in ("hunter2", "opaque-secret", "s3cr3t", "AKIA-SECRET", "0123456789abcdef")))

        # (1b) 자격증명 이름이 아닌 헤더의 JWT(X-JWT), URL 헤더(Referer·Location·Content-Location)의 토큰 쿼리·프래그먼트 토큰
        header_jwt = _jwt({"sub": "user-9", "iat": 1700000000, "exp": 1700003600}, signature="aGVhZGVyLXNpZ25hdHVyZS1zZWNyZXQtMDEyMzQ1Njc")
        jf = tflow.tflow(resp=True)
        jf.request.headers["x-jwt"] = header_jwt
        jf.request.headers["referer"] = "https://app.example.test/home?token=tok-ref-0123456789&lang=ko"
        jf.response.status_code = 302
        jf.response.headers["location"] = "com.example.app://callback?code=auth-code-0123456789&state=xyz"
        jf.response.headers["content-location"] = "/cb#access_token=frag-token-0123456789&token_type=bearer"
        await tctx.cycle(addon, jf)
        check("헤더 JWT·URL 대기", await _wait_for(lambda: any(e.get("flow_id") == jf.id for e in sink.accepted())))
        jevt = next(e for e in sink.accepted() if e.get("flow_id") == jf.id)
        jreq = {k.lower(): v for k, v in jevt["request"]["headers"]}
        jresp = {k.lower(): v for k, v in jevt["response"]["headers"]}
        check("X-JWT 헤더 JWT 전체 마스킹", jreq["x-jwt"] == f"<masked:{len(header_jwt)}>", jreq["x-jwt"])
        check("Referer 토큰 쿼리 마스킹", jreq["referer"] == "https://app.example.test/home?token=<masked:18>&lang=ko", jreq["referer"])
        check("Location 인가 코드 마스킹", jresp["location"] == "com.example.app://callback?code=<masked:20>&state=xyz", jresp["location"])
        check("프래그먼트 토큰 마스킹", jresp["content-location"] == "/cb#access_token=<masked:21>&token_type=bearer", jresp["content-location"])
        jraw = json.dumps(jevt)
        check("헤더 JWT·URL 원문 미전송", not any(s in jraw for s in ("tok-ref-0123456789", "auth-code-0123456789", "frag-token-0123456789",
                                                                   header_jwt.rsplit(".", 1)[1])))
        check("헤더 JWT 파생 정보", any(j["where"] == "header:x-jwt" and j["exp"] == 1700003600 for j in jevt["derived"]["jwt"]),
              str(jevt["derived"]["jwt"]))

        # (2) 바이너리 (Content-Type, NUL), (3) 해석 불가 인코딩, (4) 스트리밍 본문
        g = tflow.tflow(resp=True)
        g.response.headers["content-type"] = "application/octet-stream"
        g.response.content = bytes(range(256))
        n = tflow.tflow(resp=True)
        n.response.headers["content-type"] = "text/plain"
        n.response.content = b"abc\x00def" * 4
        h = tflow.tflow(resp=True)
        h.response.headers["content-encoding"] = "gzip"
        h.response.raw_content = b"\x00\x01not-gzip"
        s = tflow.tflow(resp=True)
        s.response.raw_content = None
        for flow in (g, n, h, s):
            await tctx.cycle(addon, flow)
        check("바이너리·인코딩·스트리밍 대기", await _wait_for(lambda: {g.id, n.id, h.id, s.id} <= {e.get("flow_id") for e in sink.accepted()}))
        by_id = {e.get("flow_id"): e for e in sink.accepted()}
        check("Content-Type 바이너리 → base64", by_id[g.id]["response"]["body"]["encoding"] == "base64"
              and base64.b64decode(by_id[g.id]["response"]["body"]["text"]) == bytes(range(48)))
        check("NUL 바이트 바이너리 판정", by_id[n.id]["response"]["body"]["encoding"] == "base64")
        check("해석 불가 Content-Encoding", by_id[h.id]["response"]["body"]["decoded"] is False)
        check("스트리밍 본문", by_id[s.id]["response"]["body"] == {"present": False, "streamed": True, "size": None})

        # (3b) errors="replace" 를 거부하는 charset(idna): UTF-8 로 해석해 마스킹한 본문이 전달된다 (캡처 회피 불가)
        i = tflow.tflow(resp=True)
        i.response.headers["content-type"] = "application/json; charset=idna"
        i.response.content = b'{"password":"hunter2","k":"v"}'
        await tctx.cycle(addon, i)
        check("charset=idna 대기", await _wait_for(lambda: any(e.get("flow_id") == i.id for e in sink.accepted())))
        idna_body = next(e for e in sink.accepted() if e.get("flow_id") == i.id)["response"]["body"]
        check("charset=idna → UTF-8 해석·마스킹", idna_body["encoding"] == "utf-8" and idna_body["text"] == '{"password":"<masked:7>","k":"v"}',
              str(idna_body))

        # (4b) 압축 폭탄: 전송 약 1 MiB 의 gzip 이 256 MiB 로 풀리는 응답 → 후크는 상한(body_limit + 4 KiB)까지만 해제
        packer = zlib.compressobj(1, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
        zeros = bytes(1 << 20)
        bomb_raw = b"".join([packer.compress(zeros) for _ in range(256)] + [packer.flush()])
        b = tflow.tflow(resp=True)
        b.response.headers["content-encoding"] = "gzip"
        b.response.headers["content-type"] = "application/octet-stream"
        b.response.raw_content = bomb_raw
        started = time.monotonic()
        bomb_snap = _capture_body(b.response, addon.settings.body_limit)
        took = time.monotonic() - started
        check("압축 폭탄 해제 상한", bomb_snap is not None and len(bomb_snap["content"]) <= addon.settings.body_limit + TEXT_SLACK
              and bomb_snap["truncated"] is True and bomb_snap["size"] is None and took < 1.0,
              f"{len(bomb_snap['content']) if bomb_snap else None} bytes, {took:.3f}s")
        await tctx.cycle(addon, b)
        check("압축 폭탄 이벤트 대기", await _wait_for(lambda: any(e.get("flow_id") == b.id for e in sink.accepted())))
        bomb_body = next(e for e in sink.accepted() if e.get("flow_id") == b.id)["response"]["body"]
        check("압축 폭탄 본문 서술자", bomb_body["truncated"] is True and bomb_body["size"] is None and bomb_body["decoded"] is True
              and bomb_body["sha256"] == hashlib.sha256(bomb_raw).hexdigest(), str({k: v for k, v in bomb_body.items() if k != "text"}))
        from mitmproxy.net import encoding as mitm_encoding
        for enc in ("br", "zstd"):
            other = tflow.tflow(resp=True)
            other.response.headers["content-encoding"] = enc
            other.response.raw_content = mitm_encoding.encode(bytes(16 << 20), enc)
            other_snap = _capture_body(other.response, addon.settings.body_limit)
            check(f"압축 폭탄 해제 상한 ({enc})", other_snap is not None and other_snap["decoded"] is True and other_snap["truncated"] is True
                  and len(other_snap["content"]) <= addon.settings.body_limit + TEXT_SLACK, str({k: v for k, v in (other_snap or {}).items() if k != "content"}))

        # (5) 오류 플로우, (6) WebSocket
        e = tflow.tflow(err=True)
        w = tflow.tflow(resp=True, ws=True)
        await tctx.cycle(addon, e)
        await tctx.cycle(addon, w)
        check("오류·WebSocket 대기", await _wait_for(lambda: sum(1 for x in sink.accepted() if x.get("flow_id") == w.id) >= 4
                                                   and any(x.get("flow_id") == e.id for x in sink.accepted())))
        err_evt = next(x for x in sink.accepted() if x.get("flow_id") == e.id)
        check("오류 이벤트", err_evt["event"] == "error" and err_evt["error"]["msg"] == "error" and err_evt["response"] is None)
        ws_events = [x for x in sink.accepted() if x.get("flow_id") == w.id and x["event"] == "websocket_message"]
        kinds = [(x["websocket_message"]["type"], x["websocket_message"]["encoding"]) for x in ws_events]
        check("WebSocket 메시지", kinds == [("BINARY", "base64"), ("TEXT", "utf-8"), ("TEXT", "utf-8")], str(kinds))
        check("WebSocket 텍스트", ws_events[1]["websocket_message"]["text"] == "hello text" and ws_events[0]["websocket"]["messages"] == 1)

        # (6b) 귀속 조인 키: 클라이언트 소스 포트·프록시 모드 종류 (정규 모드 Wi-Fi 기기, WireGuard 모드 터널 피어)
        from mitmproxy.proxy.mode_specs import ProxyMode
        kp = tflow.tflow(resp=True)
        kp.client_conn.peername = ("192.168.0.23", 40562)
        kw = tflow.tflow(resp=True)
        kw.client_conn.peername = ("10.0.0.1", 41522)
        kw.client_conn.proxy_mode = ProxyMode.parse("wireguard")
        await tctx.cycle(addon, kp)
        await tctx.cycle(addon, kw)
        check("귀속 조인 키 대기", await _wait_for(lambda: {kp.id, kw.id} <= {x.get("flow_id") for x in sink.accepted()}))
        keyed = {x.get("flow_id"): x["client"] for x in sink.accepted() if x.get("flow_id") in (kp.id, kw.id)}
        check("클라이언트 소스 포트·프록시 모드", keyed.get(kp.id, {}).get("port") == 40562 and keyed.get(kp.id, {}).get("mode") == "regular"
              and keyed.get(kw.id, {}).get("port") == 41522 and keyed.get(kw.id, {}).get("mode") == "wireguard"
              and str(keyed.get(kw.id, {}).get("proxy_mode") or "").startswith("wireguard"), str(keyed))

        # (7) TLS 이벤트 (실패 + 연결당 1회 협상)
        t = tflow.tflow(resp=True)
        context = pctx.Context(t.client_conn, tctx.options)
        context.server = t.server_conn
        t.client_conn.sni = "pinned.example.test"
        t.client_conn.error = "The client does not trust the proxy's certificate for pinned.example.test (tlsv1 alert unknown ca)"
        addon.tls_failed_client(tls.TlsData(t.client_conn, context))
        addon.tls_established_client(tls.TlsData(t.client_conn, context))
        addon.tls_established_client(tls.TlsData(t.client_conn, context))
        check("TLS 이벤트 대기", await _wait_for(lambda: any(x["event"] == "tls_established_client" for x in sink.accepted())))
        failed = [x for x in sink.accepted() if x["event"] == "tls_failed_client"]
        check("TLS 실패 이벤트", len(failed) == 1 and failed[0]["sni"] == "pinned.example.test" and "does not trust" in failed[0]["error"]["msg"])
        check("TLS 협상 연결당 1회", sum(1 for x in sink.accepted() if x["event"] == "tls_established_client") == 1)

        # (8) TCP 종료·오류
        tcp_ok = tflow.ttcpflow()
        tcp_err = tflow.ttcpflow(err=True)
        await tctx.cycle(addon, tcp_ok)
        await tctx.cycle(addon, tcp_err)
        check("TCP 대기", await _wait_for(lambda: {tcp_ok.id, tcp_err.id} <= {x.get("flow_id") for x in sink.accepted()}))
        by_id = {x.get("flow_id"): x for x in sink.accepted()}
        tcp_end = by_id[tcp_ok.id]
        check("tcp_end", tcp_end["event"] == "tcp_end" and tcp_end["messages"] == 2 and tcp_end["bytes_client"] == 5
              and tcp_end["bytes_server"] == 7 and tcp_end["server"]["address"] == ["address", 22] and tcp_end["client"]["tls"] is False)
        check("tcp_error", by_id[tcp_err.id]["event"] == "tcp_error" and by_id[tcp_err.id]["error"]["msg"] == "error")
        check("평문 TCP 는 payload_tls 없음", "payload_tls" not in tcp_end)
        tcp_tls = tflow.ttcpflow()                     # --ignore-hosts 통과 연결: 첫 클라이언트 메시지가 TLS ClientHello 레코드
        tcp_tls.messages[0].content = b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03" + bytes(32)
        await tctx.cycle(addon, tcp_tls)
        check("TLS 통과 TCP 대기", await _wait_for(lambda: tcp_tls.id in {x.get("flow_id") for x in sink.accepted()}))
        check("TLS 통과 TCP payload_tls", next(x for x in sink.accepted() if x.get("flow_id") == tcp_tls.id).get("payload_tls") is True)

        # (9) partial 모드: JWT 헤더·클레임 유지, 서명만 마스킹 / full 모드: 전체 마스킹 / off 모드: 원문 전송, 파생 정보는 모든 모드에서 유지
        token = _jwt({"sub": "user-1", "iat": 1700000000, "exp": 1700003600})
        signature = token.rsplit(".", 1)[1]
        unsigned = _jwt({"sub": "user-2"}, alg="none", signature="")
        tctx.configure(addon, xraygun_mask_mode="partial", xraygun_body_limit=4096)
        p = tflow.tflow(resp=True)
        p.request.headers["authorization"] = f"Bearer {token}"
        p.response.headers["content-type"] = "application/json"
        p.response.content = json.dumps({"id_token": token, "legacy": unsigned}).encode()
        await tctx.cycle(addon, p)
        tctx.configure(addon, xraygun_mask_mode="full")
        q = tflow.tflow(resp=True)
        q.request.headers["authorization"] = f"Bearer {token}"
        await tctx.cycle(addon, q)
        check("마스킹 모드 대기", await _wait_for(lambda: {p.id, q.id} <= {x.get("flow_id") for x in sink.accepted()}))
        by_id = {x.get("flow_id"): x for x in sink.accepted()}
        p_auth = dict((k.lower(), v) for k, v in by_id[p.id]["request"]["headers"])["authorization"]
        head, claims, _sig = token.split(".")
        check("partial: 서명만 마스킹", p_auth == f"Bearer {head}.{claims}.<masked:{len(signature)}>", p_auth)
        p_body = by_id[p.id]["response"]["body"]["text"]
        check("partial: 본문 JWT", f"{head}.{claims}.<masked:" in p_body and signature not in p_body and unsigned in p_body, p_body)
        jwt_info = by_id[p.id]["derived"]["jwt"]
        check("파생 JWT 정보", any(j["where"] == "authorization" and j["alg"] == "HS256" and j["age_hours"] == 1.0 and j["signed"] for j in jwt_info)
              and any(j["alg"] == "none" and j["signed"] is False for j in jwt_info), str(jwt_info))
        q_auth = dict((k.lower(), v) for k, v in by_id[q.id]["request"]["headers"])["authorization"]
        check("full: JWT 전체 마스킹", q_auth == f"Bearer <masked:{len(token)}>" and by_id[q.id]["derived"]["jwt"][0]["exp"] == 1700003600, q_auth)

        def open_flow() -> Any:
            r = tflow.tflow(resp=True, ws=True)
            r.request.path = "/v1/login?access_token=abcdef0123456789&lang=ko"
            r.request.headers["authorization"] = f"Bearer {token}"
            r.request.headers["cookie"] = "sid=s3cr3t-cookie"
            r.request.headers["content-type"] = "application/x-www-form-urlencoded"
            r.request.content = b"user=alice&password=hunter2"
            r.response.headers["content-type"] = "application/json"
            r.response.content = json.dumps({"id_token": token, "otp": "482913"}).encode()
            r.websocket.messages[-1].content = b'{"password":"hunter2"}'
            return r

        o_full, o_off = open_flow(), open_flow()
        addon.websocket_message(o_full)
        check("off: full 비교 이벤트 대기", await _wait_for(lambda: o_full.id in {x.get("flow_id") for x in sink.accepted()}))
        tctx.configure(addon, xraygun_mask_mode="off")
        addon.websocket_message(o_off)
        check("off: 원문 이벤트 대기", await _wait_for(lambda: o_off.id in {x.get("flow_id") for x in sink.accepted()}))
        by_id = {x.get("flow_id"): x for x in sink.accepted()}
        o_evt, f_evt = by_id[o_off.id], by_id[o_full.id]
        check("off: 헤더·URL·쿼리 원문", o_evt["request"]["headers"] == [list(kv) for kv in o_off.request.headers.items(multi=True)]
              and o_evt["request"]["path"] == o_off.request.path and o_evt["request"]["url"] == o_off.request.url
              and ["access_token", "abcdef0123456789"] in o_evt["request"]["query"], str(o_evt["request"]))
        check("off: 본문·WebSocket 원문", o_evt["request"]["body"]["text"] == "user=alice&password=hunter2"
              and o_evt["response"]["body"]["text"] == o_off.response.text and o_evt["websocket_message"]["text"] == '{"password":"hunter2"}')
        check("off: 파생 정보는 full 과 같음", o_evt["derived"] == {**f_evt["derived"], "mask_mode": "off"} and bool(o_evt["derived"]["jwt"])
              and o_evt["derived"]["token_params"] == ["access_token"] and "hunter2" not in json.dumps(f_evt), str(o_evt["derived"]))

        # (10) 토큰 헤더: 옵션 값, 환경 변수 XRAYGUN_INGEST_TOKEN
        before = len(sink.records)
        tctx.configure(addon, xraygun_token="")
        os.environ[_TOKEN_ENV] = "env-token-0123456789abcdef"
        addon.enqueue_event({"event": "tls_failed_client", "timestamp": time.time(), "sni": "env.example.test", "client": None,
                             "server": None, "error": {"msg": "selftest", "timestamp": time.time()}})
        check("환경 변수 토큰 대기", await _wait_for(lambda: len(sink.records) > before))
        check("환경 변수 토큰", sink.records[-1]["headers"].get("authorization") == "Bearer env-token-0123456789abcdef")
        os.environ.pop(_TOKEN_ENV, None)
        tctx.configure(addon, xraygun_token="selftest-token-0123456789")
        check("옵션 토큰", all(r["headers"].get("authorization") == "Bearer selftest-token-0123456789" for r in sink.records[:before]))

        # (11) 배치·gzip·Content-Length, 413 분할, 429 재시도, 서버 거부 계수
        tctx.configure(addon, xraygun_body_limit=4096, xraygun_batch_ms=200)
        sink.reject_over = 2
        sink.busy_first = 1
        big = []
        for i in range(8):
            fl = tflow.tflow(resp=True)
            fl.response.headers["content-type"] = "text/plain"
            fl.response.content = (f"row-{i} " * 600).encode()
            fl.comment = "reject-me" if i == 0 else ""
            big.append(fl)
            await tctx.cycle(addon, fl)
        check("배치 대기", await _wait_for(lambda: {fl.id for fl in big} <= {x.get("flow_id") for x in sink.accepted()}, 15.0))
        statuses = [r["status"] for r in sink.records]
        check("429 재시도·413 분할", 429 in statuses and 413 in statuses, str(statuses))
        check("gzip 배치", any(r["headers"].get("content-encoding") == "gzip" for r in sink.records))
        check("배치 상한", all(len(r["events"]) <= 4 for r in sink.records) and any(len(r["events"]) > 1 for r in sink.records))
        check("Content-Length 항상 포함", all(r["declared"] is not None and int(r["declared"]) == r["raw_len"] for r in sink.records))
        check("User-Agent", all(r["headers"].get("user-agent", "").startswith(USER_AGENT_PREFIX + "/") for r in sink.records))
        check("배치 스키마", all(r["doc"].get("schema") == SCHEMA and all(x.get("schema") == SCHEMA for x in r["events"]) for r in sink.records))
        check("서버 거부 계수", addon.rejected == 1, str(addon.rejected))
        sink.reject_over = None
        addon.done()
    check("종료 시 전송 완료", addon.failed == 0 and addon.sent == len(sink.accepted()), f"sent={addon.sent} accepted={len(sink.accepted())}")

    # (12) 대기열 포화: 작업 스레드 시작 전 상한 초과분 폐기, 시작 후 나머지 전송
    small = XraygunForwarder(ForwarderSettings(url=sink.url, queue=100, batch_size=50, batch_ms=20, session="queue-test"))
    accepted = sum(small.enqueue_event({"event": "tls_failed_client", "timestamp": time.time(), "sni": f"q{i}.example.test", "client": None,
                                        "server": None, "error": None}) for i in range(101))
    check("대기열 포화 폐기", accepted == 100 and small.dropped == 1, f"accepted={accepted} dropped={small.dropped}")
    small.start()
    small.stop(5.0)
    check("대기열 잔여 전송", small.sent == 100 and small.failed == 0, f"sent={small.sent}")

    # (13) 수집 서버 연결 실패: 이벤트를 폐기하지 않고 보존, 재연결(주소 복구) 시 순서대로 전송
    closed = _Sink()
    dead_url = closed.url
    closed.close()
    keeper = XraygunForwarder(ForwarderSettings(url=dead_url, batch_size=10, batch_ms=20, session="hold-test"), retry_backoff=(0.1, 0.2),
                             sleep=lambda seconds: time.sleep(min(seconds, 0.02)))
    for k in range(3):
        keeper.enqueue_event({"event": "tls_failed_client", "timestamp": time.time(), "sni": f"hold{k}.example.test", "client": None,
                              "server": None, "error": None})
    keeper.start()
    check("연결 실패 이벤트 보존", await _wait_for(lambda: keeper.held == 3, 5.0) and keeper.failed == 0 and keeper.dropped == 0,
          f"held={keeper.held} failed={keeper.failed} dropped={keeper.dropped}")
    keeper.apply_settings(ForwarderSettings(url=sink.url, batch_size=10, batch_ms=20, session="hold-test"))
    check("재연결 후 보존 이벤트 전송", await _wait_for(lambda: keeper.sent == 3 and keeper.held == 0, 5.0),
          f"sent={keeper.sent} held={keeper.held}")
    check("보존 이벤트 순서 유지", [e["sni"] for e in sink.accepted() if e.get("session") == "hold-test"] == [f"hold{k}.example.test" for k in range(3)])
    check("재연결 후 미전송 없음", keeper.stop(5.0) == 0 and keeper.failed == 0)
    return addon


def _selftest(port: int = 0) -> int:
    try:
        import mitmproxy.test.taddons  # noqa: F401
    except ImportError:
        sys.stderr.write("mitmproxy 미설치 → 자체 시험 불가 (pip install mitmproxy 후 재실행)\n")
        return 2
    logging.getLogger("xraygun.forwarder").setLevel(logging.ERROR)
    sink = _Sink(port)
    results: list[str] = []
    saved_env = os.environ.get(_TOKEN_ENV)
    try:
        addon = asyncio.run(_selftest_cases(sink, results))
    except AssertionError as e:
        sys.stdout.write(f"자체 시험 실패: {e} (통과 {len(results)}건)\n")
        return 1
    finally:
        sink.close()
        if saved_env is None:
            os.environ.pop(_TOKEN_ENV, None)
        else:
            os.environ[_TOKEN_ENV] = saved_env
    for name in results:
        sys.stdout.write(f"통과: {name}\n")
    sys.stdout.write(f"SENT={addon.sent} FAILED={addon.failed} DROPPED={addon.dropped} REJECTED={addon.rejected}\n")
    sys.stdout.write(f"자체 시험 통과: 검사 {len(results)}건, mitmproxy {_mitmproxy_version()}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m xraygun.proxy_addon", description="xraygun mitmproxy 전달 애드온")
    parser.add_argument("--selftest", action="store_true", help="taddons·tflow 기반 자체 시험 (mitmproxy 필요)")
    parser.add_argument("--port", type=int, default=0, help="자체 시험 수집 서버 포트 (기본: 임의 빈 포트)")
    args = parser.parse_args(argv)
    if args.selftest:
        return _selftest(args.port)
    sys.stdout.write((__doc__ or "").strip() + f"\n\n애드온 경로: {os.path.abspath(__file__)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
