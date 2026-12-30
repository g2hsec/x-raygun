"""정규화 플로우 모델 (DESIGN §6.1): Flow / Body / CaptureSession 데이터클래스, 고정 어휘, 라벨 사전, flow_summary.

이 모듈은 표준 라이브러리만 사용하며 xraygun.checks 를 import 하지 않는다 (checks.flow 가 여기서 상수·라벨만 가져간다).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

# ---------------------------------------------------------------------------- 고정 어휘
FLOW_KINDS: tuple[str, ...] = ("http", "websocket", "tls_failed", "tls_ok", "tcp")
HOST_CLASSES: tuple[str, ...] = ("first_party", "app_static", "third_party_sdk", "os_noise", "tracker", "ip_literal", "unknown")
ATTRIBUTION_LEVELS: tuple[str, ...] = ("exact", "strong", "probable", "weak", "excluded")
ATTRIBUTION_SCORES: dict[str, float] = {"exact": 1.0, "strong": 0.8, "probable": 0.6, "weak": 0.4, "excluded": 0.1}
# 귀속 상향 근거 (§6.5 예약 경로, flows.attribution): Flow.attribution 의 선택 키. 근거는 기존 수준을 낮추지 않고, 세션 밖 플로우는 근거만 남긴다.
#   socket_owner: {uid, packages, local, remote, state, match: app|shared|other|unknown, ts, owner_uid?, reason?}  (기기 /proc/net/tcp·tcp6 행과
#                 클라이언트 소스 포트 일치; owner_uid·reason: SDK 샌드박스 uid 의 소유 앱 uid, 격리 프로세스 uid 의 판별 불가 사유)
#   wireguard:    {peer, apps, match: app|shared|other|unknown, mode}                      (WireGuard 앱별 터널 피어에서 온 플로우)
#   hook_match:   {script, event, api, kind: url|connect, target, delta_ms}                (후킹 url·connect 이벤트와 호스트·시각 일치)
ATTRIBUTION_EVIDENCE_KEYS: tuple[str, ...] = ("socket_owner", "wireguard", "hook_match")
# 근거별 상향 수준: UID·WireGuard 는 연결·터널 단위 증명 → exact, 공유 UID(대상 앱 포함)·후킹 접속 조인(호스트·시각 일치, 연결 단위 로컬 포트 없음) → strong
ATTRIBUTION_SOURCE_LEVELS: dict[str, str] = {"uid": "exact", "uid_shared": "strong", "wireguard": "exact", "hook": "strong"}
ATTRIBUTION_SOURCE_KO: dict[str, str] = {"uid": "소켓 소유자 UID", "wireguard": "WireGuard 앱별 터널", "hook": "후킹 접속 조인"}
CA_TRUST_VALUES: tuple[str, ...] = ("system", "user", "none", "unknown")
FIRST_PARTY_SOURCES: tuple[str, ...] = ("config", "api_hosts", "static", "none")
TAGS: tuple[str, ...] = (
    "cleartext", "ws_cleartext", "tls_legacy", "weak_cipher", "token_in_url", "basic_auth", "jwt", "jwt_alg_none", "jwt_no_exp",
    "cookie_insecure", "cookie_nohttponly", "cookie_nosamesite", "no_store_missing", "pii", "marker", "decrypted", "handshake_failed",
    "third_party", "ip_literal", "version_check", "plaintext_json", "consent_before",
)
TWEAKS: tuple[str, ...] = ("ssl-kill-switch", "trust-user-certs-module")          # 자유 문자열도 허용
# 마스킹·플러그인이 함께 쓰는 패턴 원문 (checks.flow 가 masking 을 import 하지 않도록 표준 라이브러리 전용 모듈에 둔다)
TOKEN_PARAM_PATTERN = (r"(?i)^(token|access_token|id_token|refresh_token|session|sid|jsessionid|api_key|apikey|key|password|pwd|pass|otp|"
                       r"code|auth|secret)$")
PIN_BYPASS_GLOBS: tuple[str, ...] = ("bypass_pinning_*", "*unpinning*", "*pinning*", "*ssl*")   # D1 피닝 판정 보류 대상 우회 스크립트
# 버전 확인 통신(CODE-04, flow.update·version_check 태그)의 기본 필드·경로 패턴. 필드 패턴은 키 전체 또는 키 토큰(snake/kebab/camel
# 분해, 인접 토큰 결합)과 완전 일치로 판정한다 (key_matches): `conversion_id` 의 version, `rebuild` 의 build 는 버전 필드가 아니다.
VERSION_FIELD_PATTERN = r"version|versionCode|versionName|build|appVersion|app_ver|app_version|ver"
UPDATE_RESPONSE_PATTERN = (r"min_version|minVersion|minimum_version|minimumVersion|min_app_version|minAppVersion|minimum|force_update|"
                           r"forceUpdate|update_required|updateRequired|mandatory|latest_version|latestVersion|required_version|"
                           r"requiredVersion")
# 버전 확인 전용 경로 (요청 버전 필드만 있어도 후보): /version, /versions, /app-version, /version-check, /check-version, /update(s),
# /update-check, /force-update, /latest-version, /lookup. update_profile·update-password 같은 일반 자원 경로는 제외한다.
VERSION_PATH_PATTERN = (r"(?i)(?:^|/)(?:(?:app[-_]?)?versions?(?:[-_]?(?:check|info|status|policy))?|"
                        r"(?:check|force|min(?:imum)?|latest|app|client)[-_]?(?:version|update)|"
                        r"updates?(?:[-_]?(?:check|info|status|required|policy))?|lookup)(?:/|$|\?|\.)")
# 설정·부트스트랩 경로: 응답에 업데이트 필드가 있을 때만 버전 확인 통신으로 본다 (설정 요청의 버전 매개변수는 일반적)
JSON_KEY_RX = re.compile(r'"([A-Za-z_][\w.-]{0,63})"\s*:')
FORM_KEY_RX = re.compile(r"(?:^|&)([A-Za-z_][\w.-]{0,63})=")
CONFIG_PATH_PATTERN = r"(?i)(?:^|/)(?:app[-_/]?config(?:uration)?s?|appconfig|bootstrap|remote[-_]?config|config(?:uration)?s?)(?:/|$|\?|\.)"
_KEY_TOKEN_SPLIT_RX = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def key_tokens(key: Any) -> list[str]:
    """키를 토큰으로 분해: `app_version` → app, version; `appVersionCode` → app, Version, Code; `x-app-ver` → x, app, ver."""
    return [t for t in _KEY_TOKEN_SPLIT_RX.split(str(key or "")) if t]


def key_matches(rx: "re.Pattern[str]", key: Any) -> bool:
    """필드 패턴 판정: 키 전체, 단일 토큰, 또는 인접 토큰 2–3개의 결합(`_` 또는 붙여 쓴 camel)과 완전 일치(re.I 는 호출자 패턴 몫).
    부분 문자열 일치는 쓰지 않는다 (conversion_id ≠ version, rebuild ≠ build)."""
    text = str(key or "")
    if not text:
        return False
    if rx.fullmatch(text):
        return True
    tokens = key_tokens(text)
    if any(rx.fullmatch(t) for t in tokens):
        return True
    for i in range(len(tokens)):
        for j in range(i + 2, min(len(tokens), i + 3) + 1):
            seq = tokens[i:j]
            if rx.fullmatch("_".join(seq)) or rx.fullmatch("".join(seq)):
                return True
    return False


PIN_ITEMS: tuple[str, ...] = ("NETWORK-04", "NETWORK-05", "NETWORK-06")
BINARY_NOTE = "(binary 추출)"
REQUIRED_TRUST: dict[str, str] = {"NETWORK-04": "none", "NETWORK-05": "user", "NETWORK-06": "system"}
SESSION_PARAM_RX = r"^(current|latest|all|unsessioned|cap-\d{8}-\d{6}|cap-demo)$"
SESSION_POLICIES: tuple[str, ...] = ("current", "latest", "all", "unsessioned")
ENDED_REASONS: tuple[str, ...] = ("operator", "server-stop", "replaced")
MARKER_KINDS: tuple[str, ...] = ("consent", "phase")
SOURCE_KINDS: tuple[str, ...] = ("live", "har", "burp_xml", "burp_log", "caido_json", "caido_csv", "mitm")
MASK_MODES: tuple[str, ...] = ("off", "partial", "full")          # off: 원문 저장 (config.MASK_MODES 와 동일)
LEGACY_TLS_VERSIONS: tuple[str, ...] = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1")

EVENT_SCHEMA = "xraygun.flow/1"
FLOWS_SCHEMA = "xraygun.flows/1"
SESSIONS_SCHEMA = "xraygun.sessions/1"
DEMO_SESSION_ID = "cap-demo"
UNSESSIONED_WARNING = "캡처 세션 없음 → xraygun flows session start"
EVIDENCE_SUBDIR = "flows"                  # evidence_dir/flows/
FLOWS_FILE = "flows.jsonl"
EVIDENCE_FILE_REF = "flows/flows.jsonl"    # CheckResult.data['files'] 와 증적 줄에 쓰는 POSIX 참조
WEBSOCKET_SAMPLE_LIMIT = 10

# ---------------------------------------------------------------------------- 라벨 (고정)
KIND_KO: dict[str, str] = {"http": "HTTP", "websocket": "WebSocket", "tls_failed": "TLS 실패", "tls_ok": "TLS 협상", "tcp": "TCP"}
HOST_CLASS_KO: dict[str, str] = {"first_party": "1차", "app_static": "1차(정적)", "third_party_sdk": "제3자 SDK", "os_noise": "OS",
                                 "tracker": "추적", "ip_literal": "IP 리터럴", "unknown": "미분류"}
ATTRIBUTION_KO: dict[str, str] = {"exact": "확정", "strong": "높음", "probable": "중간", "weak": "낮음", "excluded": "제외"}
CA_TRUST_KO: dict[str, str] = {"system": "시스템 저장소", "user": "사용자 저장소", "none": "미설치", "unknown": "미확인"}
# CaptureSession.proxy.transport (traffic.transport) 라벨: CLI 세션 출력·리포트 세션 표·deviceproxy 가 공유 (한 곳에서만 정의)
TRANSPORT_KO: dict[str, str] = {"usb": "USB(adb reverse)", "wifi": "Wi-Fi 프록시", "wireguard": "WireGuard 터널", "manual": "수동"}
FLAG_KO: dict[str, str] = {
    "cleartext": "평문", "ws_cleartext": "WS 평문", "tls_legacy": "레거시 TLS", "weak_cipher": "취약 암호군", "token_in_url": "URL 토큰",
    "basic_auth": "Basic 인증", "jwt": "JWT", "jwt_alg_none": "JWT alg=none", "jwt_no_exp": "JWT 만료 없음",
    "cookie_insecure": "쿠키 Secure 누락", "cookie_nohttponly": "쿠키 HttpOnly 누락", "cookie_nosamesite": "쿠키 SameSite 미지정",
    "no_store_missing": "캐시 제어 누락", "pii": "개인정보", "marker": "마커", "decrypted": "복호화", "handshake_failed": "핸드셰이크 실패",
    "third_party": "제3자", "ip_literal": "IP 리터럴", "version_check": "버전 확인", "plaintext_json": "평문 JSON", "consent_before": "동의 전",
}
IMPORT_KIND_KO: dict[str, str] = {"har": "HAR 1.2", "burp_xml": "Burp 저장 항목 XML", "burp_log": "Burp 로그(실험)", "caido_json": "Caido JSON",
                                  "caido_csv": "Caido CSV", "mitm": "mitmproxy 플로우 파일", "live": "실시간"}
ENDED_REASON_KO: dict[str, str] = {"operator": "점검자 종료", "server-stop": "서버 종료", "replaced": "교체"}

_SESSION_ID_RX = re.compile(r"^cap-[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def iso(ts: float | None) -> str | None:
    """epoch 초 → ISO 8601(초 단위, 지역 시간대). None 은 None."""
    if ts is None:
        return None
    return datetime.fromtimestamp(float(ts), timezone.utc).astimezone().isoformat(timespec="seconds")


_ISO_RX = re.compile(r"^(?P<date>\d{4}-\d{2}-\d{2}|\d{8})(?:[Tt ](?P<hh>\d{2}):?(?P<mm>\d{2})(?::?(?P<ss>\d{2})(?P<frac>[.,]\d+)?)?)?"
                     r"\s*(?P<tz>[Zz]|[+-]\d{2}(?::?\d{2})?)?$")


def normalize_iso(text: str) -> str:
    """ISO 8601/RFC 3339 변형을 datetime.fromisoformat 가 모든 지원 버전(3.10 포함)에서 읽는 모양으로 정규화.

    기본형(YYYYMMDD, HHMMSS)에 구분자 삽입, 소수 초는 6자리로 절단·패딩(.NET 'o' 형식의 7자리, Fiddler 의 1자리·2자리, 나노초 9자리),
    'Z' 와 ±HHMM 시간대는 ±HH:MM. 모양이 다르면 그대로 돌려준다 (호출자가 원문도 시도)."""
    s = str(text).strip()
    m = _ISO_RX.match(s)
    if not m:
        return s
    date = m.group("date")
    if "-" not in date:
        date = f"{date[:4]}-{date[4:6]}-{date[6:]}"
    out = date
    tz = m.group("tz")
    if m.group("hh"):
        out += f"T{m.group('hh')}:{m.group('mm')}:{m.group('ss') or '00'}"
        frac = m.group("frac")
        if frac:
            out += "." + frac[1:7].ljust(6, "0")
    elif tz:
        out += "T00:00:00"
    if tz:
        if tz in ("Z", "z"):
            out += "+00:00"
        else:
            digits = tz[1:].replace(":", "")
            out += f"{tz[0]}{digits[:2]}:{digits[2:4] or '00'}"
    return out


def parse_iso(text: str | None) -> float | None:
    """ISO 8601 문자열 → epoch 초 (해석 불가 시 None). 'Z' 접미사, 자릿수 무관 소수 초, ±HHMM 시간대, 기본형을 허용한다 (normalize_iso)."""
    if not text:
        return None
    s = str(text).strip()
    raw = s[:-1] + "+00:00" if s[-1:] in ("Z", "z") else s
    for candidate in (normalize_iso(s), raw):
        try:
            dt = datetime.fromisoformat(candidate)
        except ValueError:
            continue
        try:
            if dt.tzinfo is None:
                dt = dt.astimezone()                    # Windows 는 1970-01-02 이전의 지역 시각을 OSError 로 거부한다
            return dt.timestamp()
        except (OverflowError, OSError, ValueError):
            return None
    return None


def new_session_id(now: float, existing: Iterable[str] = ()) -> str:
    """캡처 세션 id 'cap-YYYYmmdd-HHMMSS' (지역 시간). 같은 초에 이미 있으면 다음 초로 민다."""
    taken = set(existing)
    ts = int(now)
    while True:
        sid = datetime.fromtimestamp(ts).strftime("cap-%Y%m%d-%H%M%S")
        if sid not in taken:
            return sid
        ts += 1


def valid_session_id(value: Any) -> bool:
    return isinstance(value, str) and _SESSION_ID_RX.match(value) is not None


def flow_id_for(dedupe_key: str) -> str:
    """플로우 id: 'f-' + sha1(dedupe_key)[:12]."""
    return "f-" + hashlib.sha1(dedupe_key.encode("utf-8", "replace")).hexdigest()[:12]


# ---------------------------------------------------------------------------- Body

@dataclass
class Body:
    """메시지 본문 서술자. sha256/size 는 원본 전체 본문 기준(마스킹 전), preview/file 은 mask_mode 를 적용한 텍스트 (off 는 원문)."""

    present: bool = False
    streamed: bool = False
    size: int | None = None
    sha256: str | None = None
    content_type: str = ""
    encoding: str | None = None          # utf-8 | base64 | None
    truncated: bool = False
    preview: str = ""                    # 저장 본문의 미리보기 (≤ body_preview, 제어 문자는 표기로)
    file: str | None = None              # flows/bodies/<k[:2]>/<k>.txt (저장 본문 ≤ body_limit, k = 저장 본문의 SHA-256)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Any) -> "Body":
        if not isinstance(d, dict):
            return cls()
        size = d.get("size")
        return cls(present=bool(d.get("present", False)), streamed=bool(d.get("streamed", False)),
                   size=int(size) if isinstance(size, (int, float)) and not isinstance(size, bool) else None,
                   sha256=d.get("sha256") or None, content_type=str(d.get("content_type") or ""),
                   encoding=d.get("encoding") or None, truncated=bool(d.get("truncated", False)),
                   preview=str(d.get("preview") or ""), file=d.get("file") or None)


def empty_body() -> dict[str, Any]:
    return Body().to_dict()


# ---------------------------------------------------------------------------- Flow

@dataclass
class Flow:
    """정규화된 플로우 (§6.1). request/response 는 사전이며 body 키는 Body.to_dict() 모양의 사전이다.

    request 에는 §6.1 키 외에 auth_fp(인증 비밀값의 프로세스 한정 HMAC 지문 12자, 로그아웃 이후 재사용 판단용)가 들어갈 수 있다.
    extra 는 kind=tcp 의 메시지·바이트 수, URL 토큰 키·마커 라벨 등 종류별 부가 정보다. full_bodies(저장할 전체 본문, 본문 파일 기록 전까지만 보관)와
    update_kind(websocket_message 처럼 기존 플로우를 갱신하는 이벤트 표시)는 직렬화되지 않는 처리용 속성이다.
    """

    id: str
    kind: str
    session: str | None
    source: dict[str, Any]
    ts: float
    ts_end: float | None
    client: dict[str, Any]
    server: dict[str, Any]
    request: dict[str, Any] | None
    response: dict[str, Any] | None
    error: dict[str, Any] | None
    websocket: dict[str, Any] | None
    host_class: str = "unknown"
    first_party_source: str = "none"
    attribution: dict[str, Any] = field(default_factory=lambda: {"level": "weak", "score": 0.4, "methods": [], "foreground_app": None})
    tags: list[str] = field(default_factory=list)
    jwt: list[dict[str, Any]] = field(default_factory=list)
    sensitive_hits: list[str] = field(default_factory=list)
    markers: list[str] = field(default_factory=list)
    ca_trust: str = "unknown"
    bypass_active: list[str] = field(default_factory=list)
    count: int = 1
    mask_mode: str = "full"                               # 저장할 때의 traffic.mask_mode (값이 없는 이전 기록은 full)
    extra: dict[str, Any] = field(default_factory=dict)   # kind=tcp: {messages, bytes_client, bytes_server} (§6.1)

    def __post_init__(self) -> None:
        # 직렬화되지 않는 처리용 속성: 본문 파일 기록 전 전체 본문, 병합 힌트(websocket_message 갱신 등)
        self.full_bodies: dict[str, str] = {}
        self.update_kind: str | None = None
        self.assigned_by: str | None = None

    @property
    def host(self) -> str:
        return str((self.request or {}).get("host") or self.server.get("host") or self.client.get("sni") or "")

    @property
    def port(self) -> int | None:
        value = (self.request or {}).get("port") or self.server.get("port")
        return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None

    @property
    def method(self) -> str | None:
        return (self.request or {}).get("method")

    @property
    def scheme(self) -> str | None:
        return (self.request or {}).get("scheme")

    @property
    def path(self) -> str | None:
        return (self.request or {}).get("path")

    @property
    def status(self) -> int | None:
        return (self.response or {}).get("status")

    @property
    def score(self) -> float:
        value = self.attribution.get("score")
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0

    @property
    def level(self) -> str:
        return str(self.attribution.get("level") or "weak")

    @property
    def is_cleartext(self) -> bool:
        return "cleartext" in self.tags or "ws_cleartext" in self.tags

    @property
    def is_sensitive(self) -> bool:
        return bool(self.sensitive_hits or self.markers)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Flow":
        if not isinstance(d, dict):
            raise TypeError(f"플로우 레코드는 매핑이어야 함: {type(d).__name__}")
        known = set(cls.__dataclass_fields__)
        kwargs: dict[str, Any] = {k: v for k, v in d.items() if k in known}
        for key in ("id", "kind"):
            if not kwargs.get(key):
                raise ValueError(f"플로우 레코드에 {key} 없음")
        kwargs.setdefault("session", None)
        kwargs.setdefault("source", {})
        kwargs.setdefault("ts", 0.0)
        kwargs.setdefault("ts_end", None)
        kwargs.setdefault("client", {})
        kwargs.setdefault("server", {})
        kwargs.setdefault("request", None)
        kwargs.setdefault("response", None)
        kwargs.setdefault("error", None)
        kwargs.setdefault("websocket", None)
        flow = cls(**kwargs)
        flow.tags = [str(t) for t in (flow.tags or [])]
        flow.count = int(flow.count or 1)
        return flow


def merge_attribution(old: dict[str, Any] | None, new: dict[str, Any] | None) -> dict[str, Any]:
    """귀속 병합 (중복 플로우 병합·늦은 근거 상향 공통): 점수가 높은 쪽의 수준·점수·전면 앱(같으면 기존 값), methods 는 순서 유지 합집합,
    근거 키(ATTRIBUTION_EVIDENCE_KEYS)는 기존 값을 두고 비어 있는 키만 다른 쪽에서 채운다 → 근거가 늘어도 수준은 낮아지지 않는다."""
    old = dict(old or {})
    new = dict(new or {})

    def _score(d: dict[str, Any]) -> float:
        value = d.get("score")
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0

    base, other = (new, old) if _score(new) > _score(old) else (old, new)
    out = dict(base)
    methods: list[str] = []
    for m in list(old.get("methods") or []) + list(new.get("methods") or []):
        if m not in methods:
            methods.append(m)
    out["methods"] = methods
    for key in ATTRIBUTION_EVIDENCE_KEYS:
        if out.get(key) is None and other.get(key) is not None:
            out[key] = other[key]
    return out


def flow_summary(flow: Flow) -> dict[str, Any]:
    """REST 목록·WS 행 모양 (§6.1)."""
    request, response = flow.request or {}, flow.response or {}
    return {"id": flow.id, "ts": flow.ts, "kind": flow.kind, "method": request.get("method"), "scheme": request.get("scheme"),
            "host": flow.host, "port": request.get("port") or flow.server.get("port"), "path": request.get("path"),
            "status": response.get("status"), "http_version": request.get("http_version"), "tls_version": flow.client.get("tls_version"),
            "tls_failed": flow.kind == "tls_failed", "host_class": flow.host_class, "attr": flow.attribution.get("level"),
            "score": flow.attribution.get("score"), "session": flow.session, "tags": list(flow.tags),
            "sensitive": bool(flow.sensitive_hits or flow.markers), "size": (response.get("body") or {}).get("size"),
            "source_tool": flow.source.get("tool")}


# ---------------------------------------------------------------------------- CaptureSession

@dataclass
class CaptureSession:
    """캡처 세션 (§6.1, flows/sessions.json 원소). 한 번에 활성 세션은 하나다."""

    id: str
    name: str = ""
    started: str = ""
    ended: str | None = None
    ended_reason: str | None = None           # operator | server-stop | replaced | None
    auto: bool = False
    device: str | None = None
    platform: str = "android"
    app: str = ""
    proxy: dict[str, Any] = field(default_factory=dict)   # {tool, listen, transport}
    ca_trust: str = "unknown"
    ca_hash: str | None = None
    ca_fingerprint: str | None = None
    tls_floor_lowered: bool = False
    tweaks: list[str] = field(default_factory=list)
    bypass_active: list[str] = field(default_factory=list)
    hook_session_id: str | None = None
    skew_ms: int | None = None
    markers: list[dict[str, Any]] = field(default_factory=list)   # {kind: consent|phase, label, ts}
    notes: str = ""
    flows: int = 0
    tls_failures: int = 0
    proxy_reachable: bool | None = None

    @property
    def active(self) -> bool:
        return self.ended is None

    @property
    def consent_ts(self) -> float | None:
        """첫 consent 마커의 epoch 초 (없으면 None)."""
        for marker in self.markers:
            if str(marker.get("kind")) == "consent":
                return parse_iso(marker.get("ts"))
        return None

    def duration_seconds(self, now: float) -> int:
        start = parse_iso(self.started)
        if start is None:
            return 0
        end = parse_iso(self.ended) if self.ended else now
        return max(0, int((end or now) - start))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CaptureSession":
        if not isinstance(d, dict) or not d.get("id"):
            raise ValueError("캡처 세션 레코드에 id 없음")
        known = set(cls.__dataclass_fields__)
        kwargs = {k: v for k, v in d.items() if k in known}
        sess = cls(**kwargs)
        sess.tweaks = [str(t) for t in (sess.tweaks or [])]
        sess.bypass_active = [str(t) for t in (sess.bypass_active or [])]
        sess.markers = [m for m in (sess.markers or []) if isinstance(m, dict)]
        if sess.ca_trust not in CA_TRUST_VALUES:
            sess.ca_trust = "unknown"
        return sess


# ---------------------------------------------------------------------------- 보고서·오류

@dataclass
class IngestReport:
    """FlowService.ingest 결과: 봉투 검사를 통과해 대기열에 넣은 건수(accepted), 거부 목록, 배정 세션 id."""

    accepted: int = 0
    rejected: list[dict[str, Any]] = field(default_factory=list)   # [{index, reason}]
    session: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ImportReport:
    """FlowService.import_file 결과 (§6.3 (b)). assigned 는 세션 없이 저장했던 기록을 이번에 세션에 넣은 건 (merged 에 세지 않음), merged 는 중복
    병합, kept 는 merged 가운데 이미 다른 세션에 있어 세션을 바꾸지 않은 건, skipped 는 제외 호스트 등으로 버린 건, invalid 는 해석 실패."""

    kind: str
    file: str
    file_sha256: str = ""
    imported: int = 0
    assigned: int = 0
    merged: int = 0
    kept: int = 0
    skipped: int = 0
    invalid: int = 0
    elapsed_s: float = 0.0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class FlowServiceError(Exception):
    """REST 상태 코드(status_code)와 표시 문구(detail)를 가진 트래픽 서비스 오류의 공통 부모."""

    status_code = 400

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail

    def __str__(self) -> str:
        return self.detail


class SessionConflict(FlowServiceError, ValueError):
    """409: 진행 중인 캡처 세션과 충돌 (진행 중인 캡처 세션 {id} → 먼저 종료 등)."""

    status_code = 409


class SessionNotFound(FlowServiceError, KeyError):
    """404: 알 수 없는 캡처 세션."""

    status_code = 404


class SessionRequestError(FlowServiceError, ValueError):
    """400: 잘못된 세션 요청 (알 수 없는 action, ca_trust 값 오류 등)."""

    status_code = 400


class FlowQueryError(FlowServiceError, ValueError):
    """400: 잘못된 플로우 질의 인자 (since/until 형식 오류 등). ValueError 이므로 REST 라우트의 질의 인자 오류 처리에도 걸린다."""

    status_code = 400


class ImportFileError(FlowServiceError, ValueError):
    """가져오기 실패: 404(파일 없음) 또는 400(형식·크기·엔티티·범위). mitmproxy 미설치는 400 으로 안내 문구를 돌려준다."""


class IngestQueueFull(FlowServiceError, RuntimeError):
    """429: 수집 대기열 포화."""

    status_code = 429


__all__ = ["FLOW_KINDS", "HOST_CLASSES", "ATTRIBUTION_LEVELS", "ATTRIBUTION_SCORES", "ATTRIBUTION_EVIDENCE_KEYS", "ATTRIBUTION_SOURCE_LEVELS",
           "ATTRIBUTION_SOURCE_KO", "merge_attribution", "CA_TRUST_VALUES", "FIRST_PARTY_SOURCES", "TAGS",
           "TWEAKS", "TOKEN_PARAM_PATTERN", "PIN_BYPASS_GLOBS", "PIN_ITEMS", "BINARY_NOTE", "REQUIRED_TRUST", "SESSION_PARAM_RX", "SESSION_POLICIES", "ENDED_REASONS", "MARKER_KINDS", "SOURCE_KINDS",
           "VERSION_FIELD_PATTERN", "UPDATE_RESPONSE_PATTERN", "VERSION_PATH_PATTERN", "CONFIG_PATH_PATTERN", "JSON_KEY_RX", "FORM_KEY_RX", "key_tokens", "key_matches",
           "MASK_MODES", "LEGACY_TLS_VERSIONS", "EVENT_SCHEMA", "FLOWS_SCHEMA", "SESSIONS_SCHEMA", "DEMO_SESSION_ID",
           "UNSESSIONED_WARNING", "EVIDENCE_SUBDIR", "FLOWS_FILE", "EVIDENCE_FILE_REF", "WEBSOCKET_SAMPLE_LIMIT", "KIND_KO",
           "HOST_CLASS_KO", "ATTRIBUTION_KO", "CA_TRUST_KO", "TRANSPORT_KO", "FLAG_KO", "IMPORT_KIND_KO", "ENDED_REASON_KO", "iso", "parse_iso", "normalize_iso",
           "new_session_id", "valid_session_id", "flow_id_for", "Body", "empty_body", "Flow", "flow_summary", "CaptureSession",
           "IngestReport", "ImportReport", "FlowServiceError", "SessionConflict", "SessionNotFound", "SessionRequestError",
           "FlowQueryError", "ImportFileError", "IngestQueueFull"]
