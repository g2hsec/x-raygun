"""스크립트→도구 메시지 규약 xraygun.hook/1 (DESIGN §4.7): 메시지 해석·검증(kind 별 필수·선택 필드와 길이 상한), 저장 전 정리(제어 문자 표기·절단·선택 마스킹),
스크립트별 링 버퍼(중복 병합·폐기 카운트·스레드 잠금), 세션 증적 기록(jsonl 미러·로그·파일·크래시·session.json), 세션 복원,
시각 차이 계산, 라우팅(판정 메시지 → 엔진 trigger_checks, 항목별 2초 디바운스).

값 표시는 traffic.mask_mode 가 정한다. off(기본)는 원문을 그대로 저장·표시하고 제어 문자 표기와 절단만 한다. full(partial 도 같은 처리)은
이 모듈이 마스킹의 최종 책임을 진다: 프로젝트의 SENSITIVE_PATTERNS(checks/adb.py) + 이메일·UUID/IDFA·ANDROID_ID·카드번호·비밀 키=값
패턴을 `<masked:N>` (N = 가려진 길이) 으로 바꾸고, traffic.pii_markers 값은 패턴 마스킹 전에 `<marker:k>` 로 바꾼다. 이미 있는
`<masked:N>`·`<marker:k>` 자리표시자는 다시 가리지 않으므로 마스킹은 멱등이다 (복원 재생·스크립트 측 1차 마스킹과 같은 결과).
full 에서 원문은 버퍼·jsonl·WS·UI 에 도달하지 않는다. 수집 상한(스크립트별 초당 건수, jsonl·파일 증적 용량)도 이 모듈이 정의한다.
"""
from __future__ import annotations

import base64
import binascii
import collections
import copy
import hashlib
import heapq
import json
import os
import re
import shutil
import threading
import time
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable
from urllib.parse import unquote, unquote_plus

from ..checks.adb import AFTER_TOKEN_START, SENSITIVE_PATTERNS, mask_json_lists
from ..models import TEXT_CONTROL_CHARS_RX, escape_controls, single_line
from .bridges import HOOKS_RELEASED_TYPE, HOOKS_STARTED_TYPE, LOAD_BRIDGE_TYPE

SCHEMA = "xraygun.hook/1"
SESSION_SCHEMA = "xraygun.hooks/1"
KINDS = ("hello", "evidence", "finding", "verdict", "log", "file", "progress")
STATUSES = ("pass", "review", "fail")
LOG_LEVELS = ("debug", "info", "warn", "warning", "error")
PROGRESS_PHASES = ("init", "hooked", "idle", "error", "unsupported")
# dropped = 수집 상한(초당 건수)·스크립트 측 폐기로 실제로 잃은 건수, evicted = 링 버퍼 밖으로 밀려난 건수(jsonl 에는 보존) (D6)
COUNT_KEYS = ("evidence", "finding", "verdict", "log", "file", "progress", "hello", "invalid", "legacy", "dropped", "evicted", "restored")
# 저장 단계 제어 문자 집합 + 짝 없는 서로게이트(U+D800-DFFF): Java/ObjC 문자열은 짝 없는 서로게이트를 담을 수 있고 frida 는 그대로 넘긴다.
# UTF-8 로 부호화할 수 없는 값이라 \uNNNN 표기로 바꿔 jsonl 기록·WS 직렬화·중복 키 해시가 실패하지 않게 한다 (SEC-G2)
TEXT_UNSAFE_RX = re.compile(TEXT_CONTROL_CHARS_RX.pattern[:-1] + "\ud800-\udfff]")
TS_FUTURE_SLACK_MS = 24 * 3600 * 1000     # 메시지 ts 허용 창: 0 .. 호스트 수신 시각 + 1일 (밖이면 호스트 시각으로 대체, SEC-G8)
UNSAFE_FILE_EXTENSIONS = (".html", ".htm", ".js", ".mjs", ".svg", ".xml", ".xhtml", ".shtml")
SKEW_WARN_MS = 2000
HOOK_SESSIONS_KEEP = 20
INIT_POST_TYPE = "xraygun:init"
DROPPED_TYPE = "xraygun:dropped"          # 스크립트 → 호스트: {"type": ..., "dropped": 뒤이은 메시지가 없어 알리지 못한 폐기 수} (프리루드가 보냄)

# 길이·개수 상한 (§4.7 kinds 표)
API_LEN, ARGS_MAX, ARG_LEN, RET_LEN = 160, 32, 512, 512
TAGS_MAX, BACKTRACE_MAX, BACKTRACE_LEN = 16, 24, 200
EXTRA_DEPTH, EXTRA_BYTES = 3, 4096
SUMMARY_LEN, MSG_LEN, NOTE_LEN, DETAIL_LEN = 300, 1000, 300, 200
EVIDENCE_LIST_MAX, ITEMS_MAX, LEGACY_LEN, MIME_LEN = 40, 32, 1024, 80
TAG_RX = re.compile(r"^[a-z0-9:_-]{1,40}$")
TEST_RX = re.compile(r"^MASTG-TEST-\d{4}$")
ITEM_RX = re.compile(r"^(STORAGE|CRYPTO|AUTH|NETWORK|PLATFORM|CODE|RESILIENCE|PRIVACY)-\d{2}$")
FILE_NAME_RX = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
TEXT_MIME_RX = re.compile(r"^(text/|application/(json|xml|javascript|x-www-form-urlencoded|.*\+json|.*\+xml))", re.I)

FLUSH_INTERVAL_S = 1.0
FLUSH_LINES = 200
COUNT_LINE_EVERY = 100
CRASH_FILE_MAX = 1024 * 1024
MARKER_MIN_LEN = 4
MODULE_LEN = 200
CALLERS_MAX = 5                           # 병합 이벤트에 남기는 다른 호출부 수 (extra.callers)
JSONL_MAX_BYTES = 64 * 1024 * 1024        # <script>.jsonl·<script>.log 파일 1개 상한 (넘으면 파일 기록만 중단, 버퍼 축적은 계속)
FILES_MAX_BYTES = 256 * 1024 * 1024       # 세션당 file 종류 증적 저장 합계 상한
HOOK_EVENT_RATE = 500                     # 스크립트별 초당 수집 상한 (evidence·log·file·legacy·console), 순간 허용량은 2배
APP_EVENT_KINDS = ("evidence", "finding", "verdict")   # 앱 동작에서 나온 관측 (부재 판정 근거). hello·progress·log 는 제외
SESSION_ID_RX = re.compile(r"^hk-\d{8}-\d{6}-\d+(?:-\d+)?$")   # hk-<YYYYmmdd-HHMMSS>-<pid>[-n] (같은 초 재시작은 -n 접미사)
_SESSION_REF_RX = re.compile(SESSION_ID_RX.pattern.strip("^$"))   # 다른 글 안에 나오는 세션 id (referenced_sessions)

# 비밀 값을 담는 키 이름 (키=값·키: 값 형태). 키 이름이 이 단어로 끝나야 하며(auth_token, x-session-id, userPin), 단어 앞은
# 영숫자가 아니거나 camelCase 경계여야 한다 (authenticators=·pins=·tokenID= 같은 관측 라벨은 제외)
SECRET_KEY_WORDS = (r"pass(?:word|wd|phrase)?|pwd|pw|secret|token|auth(?:orization)?|session(?:[_-]?id)?|sessid|jsessionid|phpsessid|sid|"
                    r"cookie|otp(?:[_-]?code)?|pin(?:[_-]?code)?|api[_-]?key|private[_-]?key|cred(?:ential)?s?")
_SECRET_KEY_START = r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z]))"

# 프로젝트 패턴 + 추가 패턴 (이메일, UUID/IDFA, ANDROID_ID 16진 16자, 구분자 없는 카드번호, 비밀 키=값).
# 이메일: 로컬 파트를 앞 경계(클래스 문자가 앞에 없음)와 길이(RFC 5321 64자)로 묶어 긴 영숫자·base64url·16진 문자열에서 시작 위치마다
# 다시 훑지 않는다 (SEC-G3: 100k 문자 8초 → 1ms 미만)
EXTRA_PATTERNS: list[dict[str, str]] = [
    {"regex": r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}", "desc": "이메일"},
    {"regex": r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", "desc": "UUID/IDFA"},
    {"regex": r"(?<!sha256:)\b[0-9a-f]{16}\b", "desc": "ANDROID_ID"},          # sha256: 접두 해시 식별자는 제외
    {"regex": r"\b\d{16}\b", "desc": "카드번호"},
    {"regex": _SECRET_KEY_START + r"(?i:" + SECRET_KEY_WORDS + r")[\"']?\s*[:=]\s*[\"']?(?:(?i:bearer|basic|token)\s+)?[^\s\"',;&]+",
     "desc": "비밀 키=값"},
]
_SECRET_KEY_NAME_RX = re.compile(_SECRET_KEY_START + r"(?i:" + SECRET_KEY_WORDS + r")$")      # JSON 배열 값의 키 이름
# 패턴별 선행 조건 문자: 문자열에 없으면 그 패턴은 건너뛴다 (긴 본문에서 불필요한 정규식 실행 방지)
_PATTERN_NEEDLES: dict[str, str] = {"이메일": "@", "JWT": "eyJ", "Bearer 토큰": "Bearer"}
# `eyJ…` 토큰 꼬리의 `[A-Za-z0-9_-]{n,}` 구간: 구분자 '.' 이 클래스 밖이라 탐욕 일치 뒤의 되돌림은 결과를 바꾸지 못한다. 적대적 입력
# (`eyJ` 가 수만 번 반복된 긴 문자열)이 시작 위치마다 남은 구간을 다시 훑지 않도록 소유 한정자(3.11+)를 쓰고, 없으면 길이 상한으로 묶는다
_JWT_SEG_MAX = 8192
# 토큰은 영숫자 run 의 시작(퍼센트·JSON 이스케이프 바로 뒤 포함)에서만 찾는다: run 안의 모든 `eyJ` 위치에서 남은 구간을 다시 훑지 않는다 (`eyJ` 가 수만 번 이어진 입력도 선형)
_JWT_START = "eyJ" + AFTER_TOKEN_START


def _run(min_len: int, chars: str = "A-Za-z0-9_-") -> str:
    """`[chars]{min_len,}` 를 되돌림 없는 형태로 (소유 한정자 또는 길이 상한)."""
    if _POSSESSIVE:
        return f"[{chars}]{{{min_len},}}+"
    return f"[{chars}]{{{min_len},{_JWT_SEG_MAX}}}"


try:
    re.compile(r"a{1,}+")
    _POSSESSIVE = True
except re.error:                      # Python 3.10
    _POSSESSIVE = False


def _fast_pattern(regex: str, desc: str) -> str:
    """프로젝트 JWT 패턴(checks/adb.py)을 같은 의미의 되돌림 없는 형태로 바꾼다 (다른 패턴은 그대로)."""
    if desc == "JWT":
        return _JWT_START + _run(10, r"A-Za-z0-9\-_") + r"\." + _run(10, r"A-Za-z0-9\-_") + r"(?:\." + _run(0, r"A-Za-z0-9\-_") + r")?"
    return regex


MASK_PATTERNS: list[tuple[re.Pattern[str], str]] = [(re.compile(_fast_pattern(p["regex"], p["desc"])), p["desc"])
                                                   for p in SENSITIVE_PATTERNS + EXTRA_PATTERNS]
_KEY_VALUE_RX = re.compile(r"^(?P<key>[^:=\s]{1,40}[\"']?\s*[:=]\s*[\"']?)(?P<prefix>(?i:bearer|basic|token)\s+)?(?P<value>\S.*)$", re.S)
_SCHEME_PREFIX_RX = re.compile(r"^(?P<prefix>(?i:bearer|basic|token)\s+)(?P<value>\S.*)$", re.S)
_PLACEHOLDER_RX = re.compile(r"<(?:masked|marker):\d+>")
# JWT: JWS 헤더.클레임[.서명 | .<masked:N>], JWE 보호 헤더.암호화 키.IV.암호문.태그. 헤더(JWS 는 클레임까지)가 JSON 객체로 해석될 때만 토큰 전체를
# 한 구간으로 가린다 (flows.masking.mask_jwts 와 같은 규칙; hooks 패키지는 flows 를 import 하지 않으므로 사본). 서명·클레임 어느 조각도 남지 않는다.
_JWS_RX = re.compile(_JWT_START + _run(8) + r"\." + _run(4) + r"(?:\.(?:<masked:(?P<sig_masked>\d+)>|(?P<sig>" + _run(0) + r")))?")
_JWE_RX = re.compile(_JWT_START + _run(8) + r"\." + _run(0) + r"\." + _run(8) + r"\." + _run(8) + r"\." + _run(8))
# 순수 ObjC 메서드 식별자 (-[Class sel:sel:]) 는 코드 위치이지 데이터가 아니다 (password:persistence: 같은 셀렉터 훼손 방지)
_OBJC_METHOD_RX = re.compile(r"^[-+]\[[A-Za-z_$][\w$.]* [A-Za-z_][\w:]*\]$")
# plaintext-sensitive 관측의 [키, 값] 인자 쌍: 키 인자 전체가 비밀 키 이름이면 다음 인자(값)를 전부 가린다
_SECRET_KEY_ARG_RX = re.compile(r"^[\"']?[A-Za-z0-9_.-]{0,60}?" + _SECRET_KEY_START + r"(?i:" + SECRET_KEY_WORDS + r")[\"']?$")
_PHONE_INT_RX = re.compile(r"^10\d{8}$")      # 정수로 저장된 010 휴대폰 번호 (앞자리 0 소실)
# Android SharedPreferences XML 의 비밀 키 항목 (<string name="auth_token">값</string>, <int name="pin" value="1234" />): 값만 가린다
_XML_SECRET_NAME = r"name=[\"'][A-Za-z0-9_.-]*?" + _SECRET_KEY_START + r"(?i:" + SECRET_KEY_WORDS + r")[\"']"
_XML_PREF_TEXT_RX = re.compile(r"(?P<key><(?:string|set)\b[^<>]*?\b" + _XML_SECRET_NAME + r"[^<>]*>)(?P<value>[^<]+)")
_XML_PREF_ATTR_RX = re.compile(r"(?P<key><(?:int|long|float|boolean)\b[^<>]*?\b" + _XML_SECRET_NAME + r"[^<>]*?\bvalue=[\"'])(?P<value>[^\"']+)")


def _iso(ts: float | None = None) -> str:
    """epoch 초 → ISO 8601 (로컬 시간대). 플랫폼 time_t 범위 밖의 값(앱이 보낸 ts=1e300 등)은 호스트 현재 시각으로 대체한다 (SEC-G8)."""
    try:
        return datetime.fromtimestamp(ts if ts is not None else time.time()).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return datetime.fromtimestamp(time.time()).astimezone().isoformat(timespec="seconds")


# ---------------------------------------------------------------------------- 자료형 (§4.12)

@dataclass
class HookEvent:
    """후킹 메시지 1건 (수집기가 정규화한 형태, 마스킹은 mask_mode 에 따름). kind 별로 쓰이는 필드만 채워진다."""

    seq: int
    ts: float                       # 기기 epoch ms (스크립트 Date.now())
    script: str
    kind: str
    api: str | None = None
    args: list[str] = field(default_factory=list)
    ret: str | None = None
    tags: list[str] = field(default_factory=list)
    test: str | None = None
    items: list[str] = field(default_factory=list)
    backtrace: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)
    module: str | None = None
    status: str | None = None
    summary: str | None = None
    item: str | None = None
    level: str | None = None
    msg: str | None = None
    name: str | None = None
    mime: str | None = None
    path: str | None = None
    count: int = 1
    first_ts: float | None = None
    last_ts: float | None = None
    restored: bool = False
    session: str | None = None

    @property
    def ref(self) -> str:
        return f"{self.session}:{self.seq}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "HookEvent":
        known = {f for f in cls.__dataclass_fields__}
        data = {k: v for k, v in raw.items() if k in known}
        data.setdefault("seq", 0)
        data.setdefault("ts", 0.0)
        data.setdefault("script", "")
        data.setdefault("kind", "evidence")
        for key in ("args", "tags", "items", "backtrace"):
            if not isinstance(data.get(key), list):
                data[key] = []
        if not isinstance(data.get("extra"), dict):
            data["extra"] = {}
        ev = cls(**data)
        if ev.first_ts is None:
            ev.first_ts = ev.ts
        if ev.last_ts is None:
            ev.last_ts = ev.ts
        return ev


@dataclass
class SessionSignals:
    startup_terminated: bool = False
    probe_outcome: str = "pending"            # pending | terminated | callbacks | silent
    probe_loaded_at: str | None = None
    last_detach: dict[str, Any] | None = None  # {reason, crash_summary, ts}
    reconnects: int = 0
    restored_seconds: int = 0
    skew_ms: int | None = 0
    api_level: int | None = None
    os_version: str | None = None
    frida_server: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BufferSnapshot:
    events: list[HookEvent]
    verdicts: dict[tuple[str, str], HookEvent]
    counts: dict[str, int]
    signals: SessionSignals
    attached_seconds: int
    events_total: int
    bypass_active: list[str]
    probe_active: bool
    session_id: str | None
    restored_from: str | None
    skew_ms: int | None
    files: list[str]
    script_states: dict[str, str]
    dropped: int
    evicted: int = 0                # 링 버퍼 밖으로 밀려난 건수 (jsonl 에는 보존, D6)
    host_dropped: int = 0           # dropped 중 호스트 수집 상한(RateGate)이 버린 메시지 수 (로그 제외): 어떤 관측이었는지 알 수 없다


# ---------------------------------------------------------------------------- 마스킹

def _mask_segments(value: str) -> str:
    """value 의 자리표시자가 아닌 구간만 `<masked:N>` (N = 그 구간 길이). 기존 `<masked:N>`·`<marker:k>` 는 그대로 둔다 (멱등)."""
    out: list[str] = []
    pos = 0
    for m in _PLACEHOLDER_RX.finditer(value):
        if m.start() > pos:
            out.append(f"<masked:{m.start() - pos}>")
        out.append(m.group(0))
        pos = m.end()
    if pos < len(value):
        out.append(f"<masked:{len(value) - pos}>")
    return "".join(out)


def _mask_span(text: str) -> str:
    """일치 구간 → `<masked:N>`. `key=value` / `Bearer value` 형태는 키·접두어를 남긴다 (mask_match 와 같은 규칙)."""
    m = _KEY_VALUE_RX.match(text)
    if m:
        return m.group("key") + (m.group("prefix") or "") + _mask_segments(m.group("value"))
    m = _SCHEME_PREFIX_RX.match(text)
    if m:
        return m.group("prefix") + _mask_segments(m.group("value"))
    return _mask_segments(text)


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for s, e in sorted(spans):
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def normalize_markers(markers: Any) -> list[tuple[int, str]]:
    """pii_markers (목록 또는 {k: 값}) → [(k, 값)] (4자 이상, 긴 값 우선)."""
    pairs: list[tuple[int, str]] = []
    if isinstance(markers, dict):
        for k, v in markers.items():
            try:
                idx = int(k)
            except (TypeError, ValueError):
                idx = len(pairs) + 1
            if isinstance(v, str) and len(v) >= MARKER_MIN_LEN:
                pairs.append((idx, v))
    elif markers:
        for idx, v in enumerate(markers, start=1):
            if isinstance(v, str) and len(v) >= MARKER_MIN_LEN:
                pairs.append((idx, v))
    return sorted(pairs, key=lambda p: -len(p[1]))


_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")
_B64_TOKEN_RX = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,4096}={0,2}")
_B64_TOKENS_MAX = 64
_MARKER_VALUE_MAX = 256
_marker_rx_cache: dict[str, tuple[re.Pattern[str], re.Pattern[str] | None]] = {}


def _marker_pattern(value: str) -> str:
    """마커를 원문·퍼센트 인코딩(16진 대소문자 무관, 공백은 +/%20)·JSON 이스케이프(\\uXXXX, \\/)의 어떤 조합으로도 찾는 정규식
    (flows.masking 의 _encoded_pattern/_json_escaped_pattern 과 같은 규칙; hooks 는 flows 를 import 하지 않으므로 사본, SEC-G5)."""
    parts: list[str] = []
    for ch in value:
        alternatives = [re.escape(ch)]
        code = ord(ch)
        if ch == " ":
            alternatives.append(r"\+")
        if ch not in _UNRESERVED:
            alternatives.append(re.escape("".join(f"%{b:02x}" for b in ch.encode("utf-8"))))
        if code < 0x10000:
            alternatives.append(r"\\u" + f"{code:04x}")
        else:
            hi, lo = divmod(code - 0x10000, 0x400)
            alternatives.append(r"\\u" + f"{0xD800 + hi:04x}" + r"\\u" + f"{0xDC00 + lo:04x}")
        if ch == "/":
            alternatives.append(r"\\/")
        parts.append("(?:" + "|".join(alternatives) + ")")
    return "".join(parts)


def _phone_pattern(value: str) -> str | None:
    """숫자 마커(휴대폰 번호 등): 구분자 변형(공백·점·하이픈 유무)과 +82 국가 번호(선행 0 생략) 표기를 같은 값으로 본다."""
    digits = re.sub(r"\D", "", value)
    if len(digits) < 9 or len(digits) > 15 or not re.fullmatch(r"[+\d\s().-]+", value):
        return None
    sep = r"[\s.()-]?"
    if digits.startswith("0"):
        head = r"(?:\+82" + sep + r"0?|0)"
        rest = digits[1:]
    else:
        head = re.escape(digits[0])
        rest = digits[1:]
    body = sep.join(re.escape(d) for d in rest)
    return r"(?<!\d)" + head + sep + body + r"(?!\d)"


def _marker_regexes(value: str) -> tuple[re.Pattern[str], re.Pattern[str] | None]:
    cached = _marker_rx_cache.get(value)
    if cached is None:
        if len(_marker_rx_cache) > 512:
            _marker_rx_cache.clear()
        phone = _phone_pattern(value)
        cached = (re.compile(_marker_pattern(value), re.I), re.compile(phone) if phone else None)
        _marker_rx_cache[value] = cached
    return cached


def _b64_decode_text(token: str) -> str | None:
    body = token.rstrip("=")
    if len(body) < 16:
        return None
    pad = "=" * (-len(body) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(body + pad)
        except (binascii.Error, ValueError):
            continue
        if not raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
            return text
    return None


def _replace_markers_segment(segment: str, pairs: list[tuple[int, str]]) -> str:
    """자리표시자가 없는 구간 1개에 마커 치환: 원문·인코딩 변형 → 전화번호 변형 → base64 토큰(해독문에 마커가 들어 있으면 토큰 전체)."""
    out = segment
    for k, value in pairs:
        rx, phone_rx = _marker_regexes(value)
        out = rx.sub(f"<marker:{k}>", out)
        if phone_rx is not None:
            out = phone_rx.sub(f"<marker:{k}>", out)
    if len(out) >= 16 and _B64_TOKEN_RX.search(out):
        def replace_token(m: re.Match[str], _n: list[int] = [0]) -> str:
            _n[0] += 1
            if _n[0] > _B64_TOKENS_MAX:
                return m.group(0)
            decoded = _b64_decode_text(m.group(0))
            if decoded is None:
                return m.group(0)
            for k, value in pairs:
                rx, phone_rx = _marker_regexes(value)
                if rx.search(decoded) or (phone_rx is not None and phone_rx.search(decoded)):
                    return f"<marker:{k}>"
            return m.group(0)
        out = _B64_TOKEN_RX.sub(replace_token, out)
    return out


def _replace_markers(s: str, markers: Any) -> str:
    """마커 값 → `<marker:k>` (긴 값 우선). 원문 외에 퍼센트 인코딩·JSON 이스케이프·base64(토큰 전체)·전화번호 구분자/+82 변형도
    같은 값으로 치환한다 (flows 의 마커 판정과 같은 규칙, SEC-G5). 기존 자리표시자 내부는 건드리지 않는다."""
    pairs = [(k, value) for k, value in normalize_markers(markers) if len(value) <= _MARKER_VALUE_MAX]
    if not pairs:
        return s
    parts: list[str] = []
    pos = 0
    for m in _PLACEHOLDER_RX.finditer(s):
        parts.append(_replace_markers_segment(s[pos:m.start()], pairs))
        parts.append(m.group(0))
        pos = m.end()
    parts.append(_replace_markers_segment(s[pos:], pairs))
    return "".join(parts)


def _b64url_json(segment: str) -> dict[str, Any] | None:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        value = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _mask_jwts(s: str) -> str:
    """JWT(JWS·JWE) 토큰 전체 → `<masked:N>` (N = 토큰 길이). 긴 문자열(JSON 본문, key=value, Bearer …) 안에 묻힌 토큰도 대상이며
    헤더·클레임이 JSON 객체로 해석되지 않는 `eyJ…` 문자열은 다른 규칙에 맡긴다. 이미 서명만 가려진 `h.c.<masked:N>` 도 전체 길이로 합친다."""
    if "eyJ" not in s:
        return s

    def jwe(m: re.Match[str]) -> str:
        token = m.group(0)
        header = _b64url_json(token.split(".", 1)[0])
        if header is None or "enc" not in header:
            return token
        return f"<masked:{len(token)}>"

    def jws(m: re.Match[str]) -> str:
        token = m.group(0)
        head, _dot, rest = token.partition(".")
        claims = rest.split(".", 1)[0]
        if _b64url_json(head) is None or _b64url_json(claims) is None:
            return token
        sig_masked = m.group("sig_masked")
        if sig_masked is not None:
            return f"<masked:{len(token) - len(f'<masked:{sig_masked}>') + int(sig_masked)}>"
        return f"<masked:{len(token)}>"

    return _JWS_RX.sub(jws, _JWE_RX.sub(jwe, s))


def mask_text(text: Any, markers: Any = None, mode: str = "full") -> str:
    """문자열 1개 마스킹: 제어 문자 표기 → 마커 치환 → JWT 전체 → 패턴 구간 `<masked:N>`. 비문자열은 str() 후 처리. mode 가 "off" 이면
    제어 문자 표기만 하고 원문을 유지한다 (그 밖의 값은 full 과 같은 처리).

    멱등: mask_text(mask_text(x)) == mask_text(x). 이미 있는 `<masked:N>`·`<marker:k>` 는 패턴 일치 구간 안에 있어도 그대로 남고
    (N 유지), 그 밖의 구간만 새로 가린다. 순수 ObjC 메서드 식별자(-[Class sel:])는 패턴을 적용하지 않는다. 제어 문자(C0·DEL·C1, 줄바꿈·탭
    제외; CR 은 유지)와 양방향 서식 문자는 저장 전에 `\\xNN`/`\\uNNNN` 표기로 바꿔 jsonl·UI·단말 어디에도 원문 제어 시퀀스가 남지 않는다.
    """
    if text is None:
        return ""
    s = text if isinstance(text, str) else str(text)
    s = escape_controls(s, TEXT_UNSAFE_RX)
    if mode == "off":
        return s
    s = _replace_markers(s, markers)
    if _OBJC_METHOD_RX.match(s):
        return s
    s = _mask_jwts(s)
    if "name=" in s:
        for rx in (_XML_PREF_TEXT_RX, _XML_PREF_ATTR_RX):
            s = rx.sub(lambda m: m.group("key") + _mask_segments(m.group("value")), s)
    s = mask_json_lists(s, _SECRET_KEY_NAME_RX.search, _mask_segments)
    spans: list[tuple[int, int]] = []
    for rx, desc in MASK_PATTERNS:
        needle = _PATTERN_NEEDLES.get(desc)
        if needle is not None and needle not in s:
            continue
        for m in rx.finditer(s):
            if m.end() > m.start():
                spans.append((m.start(), m.end()))
    if not spans:
        return s
    out: list[str] = []
    pos = 0
    for a, b in _merge_spans(spans):
        out.append(s[pos:a])
        out.append(_mask_span(s[a:b]))
        pos = b
    out.append(s[pos:])
    return "".join(out)


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _mask_number(value: int | float, markers: Any, mode: str = "full") -> Any:
    """숫자 스칼라: 문자열 형태가 마스킹 패턴(16자리 카드번호 등)이나 정수형 010 휴대폰 번호와 일치하면 마스킹 문자열, 아니면 그대로
    (mode "off" 는 항상 그대로)."""
    if mode == "off":
        return value
    text = str(value)
    masked = mask_text(text, markers)
    if masked != text:
        return masked
    if isinstance(value, int) and _PHONE_INT_RX.match(text):
        return f"<masked:{len(text)}>"
    return value


def _mask_value(value: Any, markers: Any, depth: int, limit: int = ARG_LEN, mode: str = "full") -> Any:
    if isinstance(value, str):
        return _clip(mask_text(value, markers, mode), limit)
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return _mask_number(value, markers, mode)
    if depth <= 0:
        return _clip(mask_text(json.dumps(value, ensure_ascii=False, default=str), markers, mode), limit)
    if isinstance(value, dict):
        return {_clip(mask_text(str(k), markers, mode), 80): _mask_value(v, markers, depth - 1, limit, mode)
                for k, v in list(value.items())[:64]}
    if isinstance(value, list):
        return [_mask_value(v, markers, depth - 1, limit, mode) for v in value[:64]]
    return value


def _is_legacy(event: HookEvent) -> bool:
    """스키마 없는 send() 페이로드를 담은 이벤트 (api=send, tags=[raw]): 인자 상한이 LEGACY_LEN (1 KiB)."""
    return event.kind == "evidence" and event.api == "send" and "raw" in event.tags


def _mask_secret_pairs(args: list[str]) -> list[str]:
    """plaintext-sensitive 관측의 [키, 값] 인자 쌍: 키 인자 전체가 비밀 키 이름(auth_token, user_pin 등)이면 다음 인자를 전부 가린다."""
    out = list(args)
    for i in range(len(out) - 1):
        if _SECRET_KEY_ARG_RX.match(out[i]) and out[i + 1]:
            out[i + 1] = _mask_segments(out[i + 1])
    return out


def _frames(raw: Iterable[Any], limit: int) -> list[str]:
    """백트레이스 줄 정리: 코드 위치라 마스킹하지 않고 제어 문자 표기·절단만 한다."""
    return [_clip(escape_controls(str(b), TEXT_UNSAFE_RX), BACKTRACE_LEN) for b in list(raw)[:limit]]


def mask_event(event: HookEvent, markers: Any = None, mode: str = "full") -> HookEvent:
    """이벤트의 모든 문자열 필드를 마스킹·절단한다 (저장 직전, 루프 스레드; 복원 재생에도 같은 결과를 내도록 멱등). mode "off" 는
    원문을 유지하고 제어 문자 표기·절단만 한다.

    대상: args, ret, api, summary, msg, module, mime, name, extra(키·문자열·숫자, 깊이 3), note, evidence. backtrace 와 extra.callers 는
    코드 위치라 절단만 한다. legacy 이벤트(스키마 없는 send)의 인자는 1 KiB, 그 밖은 512자 상한.
    """
    ev = event
    arg_limit = LEGACY_LEN if _is_legacy(ev) else ARG_LEN
    args = [mask_text(a, markers, mode) for a in ev.args[:ARGS_MAX]]
    if mode != "off" and ev.kind == "evidence" and "plaintext-sensitive" in ev.tags:
        args = _mask_secret_pairs(args)
    ev.args = [_clip(a, arg_limit) for a in args]
    if ev.ret is not None:
        ev.ret = _clip(mask_text(ev.ret, markers, mode), RET_LEN)
    if ev.api is not None:
        ev.api = _clip(mask_text(ev.api, markers, mode), API_LEN)
    if ev.summary is not None:
        ev.summary = _clip(mask_text(ev.summary, markers, mode), SUMMARY_LEN)
    if ev.msg is not None:
        ev.msg = _clip(mask_text(ev.msg, markers, mode), MSG_LEN)
    if ev.module is not None:
        ev.module = _clip(mask_text(ev.module, markers, mode), MODULE_LEN)
    if ev.mime is not None:
        ev.mime = _clip(mask_text(ev.mime, markers, mode), MIME_LEN)
    if ev.name is not None:
        ev.name = _clip(mask_text(ev.name, markers, mode), 80)
    ev.backtrace = _frames(ev.backtrace, BACKTRACE_MAX)
    callers = ev.extra.pop("callers", None) if ev.extra else None
    ev.extra = _mask_value(ev.extra, markers, EXTRA_DEPTH, RET_LEN, mode) if ev.extra else {}
    if isinstance(callers, list):
        ev.extra["callers"] = _frames(callers, CALLERS_MAX)
    if "note" in ev.extra and isinstance(ev.extra["note"], str):
        ev.extra["note"] = _clip(ev.extra["note"], NOTE_LEN)
    if "evidence" in ev.extra and isinstance(ev.extra["evidence"], list):
        ev.extra["evidence"] = [_clip(mask_text(str(x), markers, mode), ARG_LEN) for x in ev.extra["evidence"][:EVIDENCE_LIST_MAX]]
    return ev


# ---------------------------------------------------------------------------- 메시지 해석

@dataclass
class ParsedMessage:
    """parse_message 결과. kind: hello|evidence|finding|verdict|log|file|progress|legacy|invalid|bridge|released|dropped|rpc|ignored|error."""

    kind: str
    event: HookEvent | None = None
    error: str | None = None
    bridge: str | None = None
    data: bytes | None = None
    payload: dict[str, Any] | None = None


def _str_field(payload: dict[str, Any], key: str, limit: int, *, required: bool = False) -> tuple[str | None, str | None]:
    value = payload.get(key)
    if value is None:
        return None, (f"{key} 누락" if required else None)
    if not isinstance(value, str):
        return None, f"{key} 형식 오류 (문자열 아님)"
    if len(value) > limit * 4:        # 상한의 4배를 넘는 값은 거부 (마스킹 전 절단 비용 제한)
        return None, f"{key} 길이 초과 ({len(value)} > {limit})"
    return value, None


def _list_field(payload: dict[str, Any], key: str, max_items: int, item_limit: int, *, rx: re.Pattern[str] | None = None,
                required: bool = False) -> tuple[list[str] | None, str | None]:
    value = payload.get(key)
    if value is None:
        return ([] if not required else None), (f"{key} 누락" if required else None)
    if not isinstance(value, list):
        return None, f"{key} 형식 오류 (목록 아님)"
    if len(value) > max_items:
        return None, f"{key} 개수 초과 ({len(value)} > {max_items})"
    out: list[str] = []
    for v in value:
        if not isinstance(v, (str, int, float, bool)) and v is not None:
            v = json.dumps(v, ensure_ascii=False, default=str)
        text = "null" if v is None else str(v)
        if len(text) > item_limit * 4:
            return None, f"{key} 원소 길이 초과 ({len(text)} > {item_limit})"
        if rx is not None and not rx.match(text):
            return None, f"{key} 원소 형식 오류: {text[:40]}"
        out.append(text)
    return out, None


def _extra_ok(value: Any, depth: int = EXTRA_DEPTH) -> bool:
    if depth < 0:
        return False
    if isinstance(value, dict):
        return all(isinstance(k, str) and _extra_ok(v, depth - 1) for k, v in value.items())
    if isinstance(value, list):
        return all(_extra_ok(v, depth - 1) for v in value)
    return True


def _invalid(error: str, kind: str = "invalid") -> ParsedMessage:
    return ParsedMessage(kind="invalid", error=f"{error} (kind={kind})")


def payload_dropped(payload: Any) -> int:
    """메시지 본문이 알리는 스크립트 측 폐기 수 (없거나 양의 정수가 아니면 0)."""
    n = payload.get("dropped") if isinstance(payload, dict) else None
    return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0


def parse_message(script: str, message: dict[str, Any], data: bytes | None = None, *, now_ms: float | None = None,
                  line_offset: int = 0) -> ParsedMessage:
    """frida 메시지 → ParsedMessage. 저장 가능한 이벤트는 event(seq 미배정, 마스킹 전) 에 담긴다.

    - type=error (스크립트 미처리 예외) → kind error, event(log, level=error, msg=description, extra.line=사용자 줄 번호)
    - type=log → kind log 이벤트 (console.* 는 보통 로그 핸들러로 오지만 메시지로 와도 처리)
    - type=send: payload.type == frida:load-bridge → kind bridge; xraygun:hooks-started → hooking; xraygun:hooks-released → released; xraygun:dropped → dropped; frida:rpc 목록 → ignored; schema 없는 payload → legacy evidence
      (api=send, args=[json ≤ 1 KiB], tags=[raw]); schema 불일치·kind 미지정·필드 오류·상한 초과 → invalid(error 사유)
    """
    ts_now = float(now_ms if now_ms is not None else time.time() * 1000)
    mtype = message.get("type") if isinstance(message, dict) else None
    if mtype == "error":
        # 스크립트 미처리 예외의 설명·console 출력은 길이 상한이 없는 입력: 마스킹(정규식) 전에 저장 상한의 4배로 자른다 (SEC-G3)
        desc = str(message.get("description") or "스크립트 오류")[:MSG_LEN * 4]
        line = message.get("lineNumber")
        user_line = None
        try:
            if line is not None:
                n = int(line) - int(line_offset)
                user_line = n if n > 0 else None
        except (TypeError, ValueError):
            user_line = None
        extra: dict[str, Any] = {"stack": str(message.get("stack") or "")[:2000], "fileName": message.get("fileName"),
                                 "line": user_line, "column": message.get("columnNumber")}
        ev = HookEvent(seq=0, ts=ts_now, script=script, kind="log", level="error", msg=desc, extra=extra)
        return ParsedMessage(kind="error", event=ev)
    if mtype == "log":
        level = str(message.get("level") or "info")
        level = "warn" if level == "warning" else level
        ev = HookEvent(seq=0, ts=ts_now, script=script, kind="log", level=level, msg=str(message.get("payload") or "")[:MSG_LEN * 4])
        return ParsedMessage(kind="log", event=ev)
    if mtype != "send":
        return ParsedMessage(kind="ignored")
    payload = message.get("payload")
    if isinstance(payload, list) and payload[:1] == ["frida:rpc"]:
        return ParsedMessage(kind="ignored")
    if isinstance(payload, dict) and payload.get("type") == LOAD_BRIDGE_TYPE:
        return ParsedMessage(kind="bridge", bridge=str(payload.get("name") or ""), payload=payload)
    if isinstance(payload, dict) and payload.get("type") == HOOKS_STARTED_TYPE:
        return ParsedMessage(kind="hooking")
    if isinstance(payload, dict) and payload.get("type") == HOOKS_RELEASED_TYPE:
        return ParsedMessage(kind="released", payload=payload)
    if isinstance(payload, dict) and payload.get("type") == DROPPED_TYPE:
        return ParsedMessage(kind="dropped", payload=payload)
    if not isinstance(payload, dict) or "schema" not in payload:
        raw = json.dumps(payload, ensure_ascii=False, default=str) if not isinstance(payload, str) else payload
        ev = HookEvent(seq=0, ts=ts_now, script=script, kind="evidence", api="send", args=[raw[:LEGACY_LEN]], tags=["raw"])
        return ParsedMessage(kind="legacy", event=ev, data=data)
    if payload.get("schema") != SCHEMA:
        return _invalid(f"알 수 없는 스키마: {payload.get('schema')}", str(payload.get("kind")))
    kind = payload.get("kind")
    if kind not in KINDS:
        return _invalid("알 수 없는 kind", str(kind))
    ts_raw = payload.get("ts")
    ts = float(ts_raw) if isinstance(ts_raw, (int, float)) and not isinstance(ts_raw, bool) else ts_now
    if not (0.0 <= ts <= ts_now + TS_FUTURE_SLACK_MS):      # NaN·음수·먼 미래(1e300 등) → 호스트 수신 시각 (SEC-G8)
        ts = ts_now
    ev = HookEvent(seq=0, ts=ts, script=script, kind=str(kind))
    extra_in = payload.get("extra")
    if extra_in is not None and (not isinstance(extra_in, dict) or not _extra_ok(extra_in)
                                 or len(json.dumps(extra_in, ensure_ascii=False, default=str)) > EXTRA_BYTES):
        return _invalid("extra 형식 오류 (객체 깊이 3 이하, 4 KiB 이하)", str(kind))
    ev.extra = dict(extra_in) if isinstance(extra_in, dict) else {}
    for name in ("callers", "dropped"):           # 호스트가 쓰는 이름: 다른 호출부는 마스킹하지 않고 폐기 수는 그대로 더하므로 스크립트가 extra 에 넣은 값은 받지 않는다
        ev.extra.pop(name, None)
    if payload_dropped(payload):
        ev.extra["dropped"] = payload_dropped(payload)
    if kind == "hello":
        for key in ("fridaVersion", "runtime", "pid", "arch", "platform", "deviceNow"):
            if key not in payload:
                return _invalid(f"{key} 누락", "hello")
        if not isinstance(payload.get("deviceNow"), (int, float)) or isinstance(payload.get("deviceNow"), bool):
            return _invalid("deviceNow 형식 오류", "hello")
        bridges = payload.get("bridges")
        ev.extra.update({
            "fridaVersion": str(payload["fridaVersion"])[:40], "runtime": str(payload["runtime"])[:20],
            "pid": payload["pid"] if isinstance(payload["pid"], int) else None, "arch": str(payload["arch"])[:20],
            "platform": str(payload["platform"])[:20], "deviceNow": float(payload["deviceNow"]),
            "bridges": {str(k): str(v) for k, v in bridges.items()} if isinstance(bridges, dict) else {},
        })
        ev.msg = f"Frida {ev.extra['fridaVersion']} ({ev.extra['runtime']})"
        return ParsedMessage(kind="hello", event=ev, payload=payload)
    if kind in ("evidence", "finding", "verdict"):
        items, err = _list_field(payload, "items", ITEMS_MAX, 20, rx=ITEM_RX)
        if err:
            return _invalid(err, kind)
        ev.items = items or []
        test, err = _str_field(payload, "test", 20)
        if err:
            return _invalid(err, kind)
        if test is not None and not TEST_RX.match(test):
            return _invalid("test 형식 오류 (MASTG-TEST-NNNN)", kind)
        ev.test = test
        tags, err = _list_field(payload, "tags", TAGS_MAX, 40, rx=TAG_RX)
        if err:
            return _invalid(err, kind)
        ev.tags = tags or []
        bt, err = _list_field(payload, "backtrace", BACKTRACE_MAX, BACKTRACE_LEN)
        if err:
            return _invalid(err, kind)
        ev.backtrace = bt or []
        frame = payload.get("app_frame")            # 네이티브 스택에서 앱 모듈의 첫 프레임 번호 (호스트는 모듈 경로를 모른다)
        if isinstance(frame, int) and not isinstance(frame, bool) and 0 <= frame < len(ev.backtrace):
            ev.extra["app_frame"] = frame
    if kind == "evidence":
        api, err = _str_field(payload, "api", API_LEN, required=True)
        if err:
            return _invalid(err, kind)
        args, err = _list_field(payload, "args", ARGS_MAX, ARG_LEN, required=True)
        if err:
            return _invalid(err, kind)
        ret, err = _str_field(payload, "ret", RET_LEN)
        if err:
            return _invalid(err, kind)
        module, err = _str_field(payload, "module", 200)
        if err:
            return _invalid(err, kind)
        ev.api, ev.args, ev.ret, ev.module = api, args or [], ret, module
        return ParsedMessage(kind="evidence", event=ev, data=data)
    if kind in ("finding", "verdict"):
        status = payload.get("status")
        if status not in STATUSES:
            return _invalid("status 형식 오류 (pass|review|fail)", kind)
        summary, err = _str_field(payload, "summary", SUMMARY_LEN, required=True)
        if err:
            return _invalid(err, kind)
        ev.status, ev.summary = str(status), summary
        if kind == "verdict":
            item, err = _str_field(payload, "item", 20, required=True)
            if err:
                return _invalid(err, kind)
            if not ITEM_RX.match(item or ""):
                return _invalid("item 형식 오류", kind)
            ev.item = item
            evidence, err = _list_field(payload, "evidence", EVIDENCE_LIST_MAX, ARG_LEN)
            if err:
                return _invalid(err, kind)
            if evidence:
                ev.extra["evidence"] = evidence
        else:
            api, err = _str_field(payload, "api", API_LEN)
            if err:
                return _invalid(err, kind)
            args, err = _list_field(payload, "args", ARGS_MAX, ARG_LEN)
            if err:
                return _invalid(err, kind)
            ev.api, ev.args = api, args or []
        return ParsedMessage(kind=str(kind), event=ev, data=data)
    if kind == "log":
        level = payload.get("level")
        if level not in LOG_LEVELS:
            return _invalid("level 형식 오류 (debug|info|warn|warning|error)", kind)
        msg, err = _str_field(payload, "msg", MSG_LEN, required=True)
        if err:
            return _invalid(err, kind)
        ev.level, ev.msg = ("warn" if level == "warning" else str(level)), msg
        return ParsedMessage(kind="log", event=ev)
    if kind == "file":
        name, err = _str_field(payload, "name", 80, required=True)
        if err:
            return _invalid(err, kind)
        if not FILE_NAME_RX.match(name or ""):
            return _invalid("name 형식 오류 ([A-Za-z0-9._-]{1,80})", kind)
        mime, err = _str_field(payload, "mime", MIME_LEN, required=True)
        if err:
            return _invalid(err, kind)
        text = ev.extra.get("text") if isinstance(ev.extra.get("text"), str) else None
        if data is None and text is None:
            return _invalid("file 내용 누락 (binary data 또는 extra.text)", kind)
        items, err = _list_field(payload, "items", ITEMS_MAX, 20, rx=ITEM_RX)
        if err:
            return _invalid(err, kind)
        ev.items = items or []
        test, err = _str_field(payload, "test", 20)
        if err or (test is not None and not TEST_RX.match(test)):
            return _invalid(err or "test 형식 오류 (MASTG-TEST-NNNN)", kind)
        ev.test = test
        note, err = _str_field(payload, "note", NOTE_LEN)
        if err:
            return _invalid(err, kind)
        if note is not None:
            ev.extra["note"] = note
        size = payload.get("size")
        ev.extra["size"] = int(size) if isinstance(size, int) and not isinstance(size, bool) else (len(data) if data else len(text or ""))
        ev.name, ev.mime = name, mime
        payload_bytes = data if data is not None else (text or "").encode("utf-8")
        if text is not None and "text" in ev.extra:
            del ev.extra["text"]
        return ParsedMessage(kind="file", event=ev, data=payload_bytes)
    # progress
    phase = payload.get("phase")
    if phase not in PROGRESS_PHASES:
        return _invalid("phase 형식 오류 (init|hooked|idle|error|unsupported)", kind)
    detail, err = _str_field(payload, "detail", DETAIL_LEN)
    if err:
        return _invalid(err, kind)
    progress: dict[str, Any] = {"phase": str(phase)}
    for key in ("hooked", "failed", "done", "total"):
        value = payload.get(key)
        if value is not None:
            if not isinstance(value, int) or isinstance(value, bool):
                return _invalid(f"{key} 형식 오류 (정수)", kind)
            progress[key] = value
    if payload.get("partial") is True:            # 선택 필드: 스크립트가 관측 창의 일부만 본다고 알린다 (부재 판정은 pass 대신 review, SEM-09)
        progress["partial"] = True
    if detail is not None:
        progress["detail"] = detail
    ev.extra.update(progress)
    ev.msg = detail
    return ParsedMessage(kind="progress", event=ev)


# ---------------------------------------------------------------------------- 버퍼

class SeqCounter:
    """세션 전역 단조 증가 seq (스크립트 간 공유, 복원 시 bump_to 로 이어 간다)."""

    def __init__(self, start: int = 0) -> None:
        self._value = int(start)
        self._lock = threading.Lock()

    def next(self) -> int:
        with self._lock:
            self._value += 1
            return self._value

    @property
    def value(self) -> int:
        return self._value

    def bump_to(self, value: int) -> None:
        with self._lock:
            self._value = max(self._value, int(value))


def dedupe_key(event: HookEvent) -> tuple[str, str]:
    # surrogatepass: 마스킹 전 이벤트(테스트·가져오기)에 짝 없는 서로게이트가 있어도 해시가 실패하지 않는다 (저장 이벤트는 마스킹이 표기로 바꾼다)
    return (event.api or "", hashlib.sha1(json.dumps(event.args, ensure_ascii=False).encode("utf-8", "surrogatepass")).hexdigest())


# 플랫폼·런타임·WebView 의 Java 프레임 (프리루드 xr.platformFrame 과 같은 목록)
_PLATFORM_FRAME_RX = re.compile(r"(?:android|androidx|com\.android|java|javax|jdk|kotlin|kotlinx|dalvik|libcore|sun|org\.chromium)\.|[^(]*\(chromium-")
_FRAME_ADDRESS_RX = re.compile(r"^0x[0-9a-fA-F]+\s+")


def event_caller(event: HookEvent, package: str = "") -> str | None:
    """백트레이스에서 호출한 쪽의 프레임: Java 스택은 플랫폼 것이 아닌 첫 프레임(앱 자신의 패키지는 com.android. 아래여도 앱), 네이티브
    스택은 스크립트가 알린 앱 모듈의 첫 프레임(실행마다 바뀌는 주소는 뺀다). 알 수 없으면 None."""
    java = [f for f in (str(b).strip() for b in event.backtrace) if f.startswith("at ")]
    for frame in java:
        name = frame[3:].lstrip()
        if (package and name.startswith(package + ".")) or not _PLATFORM_FRAME_RX.match(name):
            return frame
    index = event.extra.get("app_frame")
    if java or not isinstance(index, int) or not 0 <= index < len(event.backtrace):
        return None
    return _FRAME_ADDRESS_RX.sub("", str(event.backtrace[index]).strip()) or None


def _copy_extra(value: Any, depth: int = EXTRA_DEPTH + 1) -> Any:
    """extra 사전의 구조 사본 (dict/list 만 복제, 스칼라 공유). copy.deepcopy 보다 수 배 빠르다 (D8)."""
    if depth <= 0:
        return value
    if isinstance(value, dict):
        return {k: _copy_extra(v, depth - 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_copy_extra(v, depth - 1) for v in value]
    return value


def copy_event(event: HookEvent) -> HookEvent:
    """이벤트 사본 (목록·extra 분리). 플러그인 워커 스레드에 넘기는 스냅샷 원소."""
    return replace(event, args=list(event.args), tags=list(event.tags), items=list(event.items), backtrace=list(event.backtrace),
                   extra=_copy_extra(event.extra) if event.extra else {})


class ScriptBuffer:
    """스크립트 1개의 관측 링 버퍼: deque(maxlen=max_events) + evidence 중복 병합표 + 카운터 + 폐기·밀림 수. append/read 는 lock 아래.

    snapshot() 은 버퍼가 바뀌지 않았으면(version 동일) 마지막 사본 목록을 다시 쓴다: 주기 플러그인 수십 개가 같은 가득 찬 링을 매번
    복사하지 않는다 (D8). 사본 원소는 읽기 전용으로 다룬다 (플러그인은 이벤트를 바꾸지 않는다).
    """

    def __init__(self, name: str, max_events: int, counter: SeqCounter, lock: threading.Lock | None = None, package: str = "") -> None:
        self.name = name
        self.package = package           # 대상 앱 패키지 (event_caller)
        self.max_events = max(1, int(max_events))
        self.counter = counter
        self.lock = lock or threading.Lock()
        self.events: collections.deque[HookEvent] = collections.deque(maxlen=self.max_events)
        self.dedupe: dict[tuple[str, str], HookEvent] = {}
        self.counts: dict[str, int] = {k: 0 for k in COUNT_KEYS}
        self.errors = 0
        self.last_seq = 0
        self.dropped = 0                 # 수집 상한·스크립트 측 폐기로 실제로 잃은 건수
        self.host_dropped = 0            # 그중 호스트 수집 상한이 버린 메시지 수 (로그 제외)
        self.evicted = 0                 # 링 버퍼 밖으로 밀려난 건수 (jsonl 에는 남아 있다)
        self.first_evidence_ts: float | None = None
        self.version = 0                 # add/clear 마다 증가 (스냅샷 사본 재사용 판단)
        self._cache: tuple[int, list[HookEvent]] | None = None

    def add(self, event: HookEvent, *, session: str | None = None) -> tuple[HookEvent, bool]:
        """이벤트 추가. evidence 는 (api, sha1(args)) 가 같은 기존 이벤트에 count/last_ts 만 더한다 → (저장 이벤트, 병합 여부).

        복원 이벤트에 라이브 관측이 병합되면 restored 표시를 지우고 extra.restored_count 에 복원분 count 를 남긴다: 이 세션에서 다시
        관측된 API 를 '복원' 으로만 보이지 않게 한다 (D11). 라이브 관측이 병합되면 항목 힌트(items)는 그 관측의 값으로 바뀐다: 같은
        API·인자의 힌트는 현재 스크립트의 라우팅이 정하므로, 이전 스크립트 버전이 기록한 복원 이벤트의 힌트가 새 항목 라우팅을 가리지 않는다.
        백트레이스는 첫 이벤트의 것만 남으므로 다른 호출부는 extra.callers 에 모은다 (_note_callers)."""
        with self.lock:
            self.version += 1
            if event.kind == "evidence":
                key = dedupe_key(event)
                existing = self.dedupe.get(key)
                if existing is not None:
                    added = max(1, int(event.count or 1))       # 복원 재생된 줄은 저장된 count 를 그대로 더한다
                    if existing.restored and not event.restored:
                        existing.restored = False
                        existing.extra["restored_count"] = existing.count
                        self.counts["restored"] = max(0, self.counts["restored"] - 1)
                    existing.count += added
                    latest = event.last_ts if event.last_ts is not None else event.ts
                    existing.last_ts = latest if existing.last_ts is None else max(existing.last_ts, latest)
                    for tag in event.tags:
                        if tag not in existing.tags and len(existing.tags) < TAGS_MAX:
                            existing.tags.append(tag)
                    if not event.restored and list(event.items) != list(existing.items):
                        existing.items = list(event.items)          # 항목 힌트는 현재 스크립트의 라우팅 (복원된 옛 힌트 대체)
                    self._note_callers(existing, event)
                    self.counts["evidence"] += added
                    self._add_dropped(event)
                    return existing, True
            if event.seq <= 0:
                event.seq = self.counter.next()
            else:
                self.counter.bump_to(event.seq)
            event.session = session or event.session
            if event.first_ts is None:
                event.first_ts = event.ts
            if event.last_ts is None:
                event.last_ts = event.ts
            if len(self.events) == self.max_events:
                evicted = self.events[0]
                if evicted.kind == "evidence" and self.dedupe.get(dedupe_key(evicted)) is evicted:
                    del self.dedupe[dedupe_key(evicted)]
                self.evicted += 1
                self.counts["evicted"] += 1
            self.events.append(event)
            if event.kind == "evidence":
                self.dedupe[dedupe_key(event)] = event
                if self.first_evidence_ts is None:
                    self.first_evidence_ts = event.ts
            self.counts[event.kind] = self.counts.get(event.kind, 0) + 1
            if event.restored:
                self.counts["restored"] += 1
            if event.kind == "log" and event.level == "error":
                self.errors += 1
            self._add_dropped(event)
            self.last_seq = max(self.last_seq, event.seq)
            return event, False

    def _add_dropped(self, event: HookEvent) -> None:
        """(lock 아래) 이벤트에 실려 온 폐기 수. 검증하지 않던 이전 버전의 파일에서 온 값일 수 있으므로 셀 수 없는 값은 0 이다."""
        n = payload_dropped(event.extra)
        self.dropped += n
        self.counts["dropped"] += n

    def _note_callers(self, existing: HookEvent, event: HookEvent) -> None:
        """(lock 아래) 병합되는 이벤트의 호출부가 저장된 이벤트의 것과 다르면 extra.callers 에 더한다 (서로 다른 것 CALLERS_MAX 개까지). 프레임워크가
        먼저 부른 API 를 앱이 같은 인자로 부르면 건수만 늘어, 앱의 호출부가 어디에도 남지 않는다. 목록이 SDK 의 호출부로 찼으면 앱 패키지의
        것이 마지막 SDK 자리를 대신한다."""
        def of_app(frame: str) -> bool:
            return bool(self.package) and frame.startswith(f"at {self.package}.")

        known = list(existing.extra.get("callers") or [])
        own = event_caller(existing, self.package)
        for frame in [event_caller(event, self.package), *(event.extra.get("callers") or [])]:
            if not frame or frame == own or frame in known:
                continue
            others = [i for i, k in enumerate(known) if not of_app(k)]
            if len(known) < CALLERS_MAX:
                known.append(frame)
            elif of_app(frame) and others:
                known[others[-1]] = frame
        if known:
            existing.extra["callers"] = known

    def touch(self) -> None:
        """저장 이벤트를 add() 밖에서 바꿨을 때(file 증적 경로 기록 등) 스냅샷 사본을 무효화한다."""
        with self.lock:
            self.version += 1

    def _copies(self) -> list[HookEvent]:
        """(lock 아래) 현재 내용의 사본 목록. 버전이 같으면 이전 사본을 재사용한다."""
        cache = self._cache
        if cache is not None and cache[0] == self.version:
            return cache[1]
        copies = [copy_event(e) for e in self.events]
        self._cache = (self.version, copies)
        return copies

    def snapshot(self, since_seq: int = 0, kinds: Iterable[str] | None = None, items: Iterable[str] | None = None,
                 limit: int | None = None) -> list[HookEvent]:
        """조건에 맞는 이벤트 사본 (seq 오름차순). 사본은 버퍼가 바뀔 때까지 호출자 사이에 공유되므로 읽기 전용으로 다룬다."""
        kind_set = set(kinds) if kinds else None
        item_set = set(items) if items else None
        with self.lock:
            base = self._copies()
        if since_seq <= 0 and kind_set is None and item_set is None:
            out = list(base)
        else:
            out = [e for e in base
                   if e.seq > since_seq and (kind_set is None or e.kind in kind_set)
                   and (item_set is None or (not e.items and e.item is None) or any(i in e.items or i == e.item for i in item_set))]
        if limit is not None:
            out = out[:limit]
        return out

    def get(self, seq: int) -> HookEvent | None:
        with self.lock:
            for e in self.events:
                if e.seq == seq:
                    return copy_event(e)
        return None

    def __len__(self) -> int:
        return len(self.events)

    def clear(self) -> None:
        with self.lock:
            self.version += 1
            self._cache = None
            self.events.clear()
            self.dedupe.clear()
            self.counts = {k: 0 for k in COUNT_KEYS}
            self.errors = 0
            self.dropped = 0
            self.host_dropped = 0
            self.evicted = 0
            self.first_evidence_ts = None


class BufferSet:
    """세션의 스크립트 버퍼 묶음: 공유 seq, 판정표 verdicts[(script, item)], 종합 카운트·스냅샷.

    쓰기는 루프 스레드, 읽기는 플러그인 워커 스레드에서도 온다. buffers·verdicts 사전의 삽입·순회는 모두 lock 아래(또는 lock 아래에서
    만든 사본)에서 한다 (dictionary changed size during iteration 방지).
    """

    def __init__(self, max_events: int, package: str = "") -> None:
        self.max_events = int(max_events)
        self.package = str(package or "")
        self.counter = SeqCounter()
        self.lock = threading.Lock()
        self.buffers: dict[str, ScriptBuffer] = {}
        self.verdicts: dict[tuple[str, str], HookEvent] = {}
        self.origins: dict[int, str] = {}        # 재생한 이벤트의 seq → 원본 참조 <세션>:<seq> (replay_session)
        self.invalid = 0
        self.legacy = 0

    def buffer(self, name: str) -> ScriptBuffer:
        with self.lock:
            buf = self.buffers.get(name)
            if buf is None:
                buf = ScriptBuffer(name, self.max_events, self.counter, package=self.package)
                self.buffers[name] = buf
            return buf

    def add(self, event: HookEvent, *, session: str | None = None) -> tuple[HookEvent, bool]:
        stored, merged = self.buffer(event.script).add(event, session=session)
        if stored.kind == "verdict" and stored.item and not merged:
            with self.lock:
                self.verdicts[(stored.script, stored.item)] = stored
        return stored, merged

    def _selected(self, scripts: Iterable[str] | None) -> list[ScriptBuffer]:
        """이름 목록(None = 전부)에 해당하는 버퍼들 (lock 아래에서 만든 사본)."""
        with self.lock:
            if scripts is None:
                return list(self.buffers.values())
            return [b for b in (self.buffers.get(n) for n in scripts) if b is not None]

    def events(self, scripts: Iterable[str] | None = None, since_seq: int = 0, *, kinds: Iterable[str] | None = None,
               items: Iterable[str] | None = None, limit: int = 1000) -> list[HookEvent]:
        out: list[HookEvent] = []
        for buf in self._selected(list(scripts) if scripts is not None else None):
            out.extend(buf.snapshot(since_seq, kinds, items))
        out.sort(key=lambda e: e.seq)
        return out[:max(0, int(limit))]

    def get(self, seq: int) -> HookEvent | None:
        for buf in self._selected(None):
            ev = buf.get(seq)
            if ev is not None:
                return ev
        return None

    def counts(self, scripts: Iterable[str] | None = None) -> dict[str, int]:
        total = {k: 0 for k in COUNT_KEYS}
        for buf in self._selected(list(scripts) if scripts is not None else None):
            with buf.lock:
                items = list(buf.counts.items())
            for k, v in items:
                total[k] = total.get(k, 0) + v
        total["invalid"] = self.invalid
        total["legacy"] = self.legacy
        return total

    def verdicts_for(self, scripts: Iterable[str]) -> dict[tuple[str, str], HookEvent]:
        """지정 스크립트들의 판정표 사본 (lock 아래)."""
        names = set(scripts)
        with self.lock:
            return {k: v for k, v in self.verdicts.items() if k[0] in names}

    def total_events(self) -> int:
        return sum(len(b) for b in self._selected(None))

    def has_events(self) -> bool:
        return any(len(b) for b in self._selected(None))

    def script_has_events(self, name: str) -> bool:
        return any(len(b) for b in self._selected([name]))

    def app_events(self) -> int:
        """앱 동작에서 나온 관측 수 (evidence·finding·verdict, 중복 병합·복원 포함). hello·progress·log 는 세지 않는다 → 부재 판정 근거."""
        total = 0
        for buf in self._selected(None):
            with buf.lock:
                total += sum(int(buf.counts.get(k, 0)) for k in APP_EVENT_KINDS)
        return total

    def stored(self) -> list[HookEvent]:
        """저장된 이벤트 객체 (사본 아님, seq 순). 루프 스레드 전용: 세션 id 기록, 새 세션 jsonl 로의 이월."""
        out: list[HookEvent] = []
        for buf in self._selected(None):
            with buf.lock:
                out.extend(buf.events)
        out.sort(key=lambda e: e.seq)
        return out

    def note_dropped(self, script: str, n: int = 1, *, host: int = 0) -> None:
        """이벤트에 실려 오지 않은 폐기 수를 해당 스크립트에 더한다. host 는 n 중 호스트 수집 상한(초당 건수)이 버린 메시지 수."""
        buf = self.buffer(script)
        with buf.lock:
            buf.dropped += int(n)
            buf.host_dropped += int(host)
            buf.counts["dropped"] = buf.counts.get("dropped", 0) + int(n)

    def dropped(self, scripts: Iterable[str] | None = None) -> int:
        return sum(b.dropped for b in self._selected(list(scripts) if scripts is not None else None))

    def host_dropped(self, scripts: Iterable[str] | None = None) -> int:
        """dropped 중 호스트 수집 상한이 버린 메시지 수. 스크립트의 빈도 제한과 달리 찾던 관측이 섞였는지 알 수 없다."""
        return sum(b.host_dropped for b in self._selected(list(scripts) if scripts is not None else None))

    def evicted(self, scripts: Iterable[str] | None = None) -> int:
        """링 버퍼 밖으로 밀려난 건수 (jsonl 에는 보존). 폐기(dropped)와 구분한다 (D6)."""
        return sum(b.evicted for b in self._selected(list(scripts) if scripts is not None else None))

    def clear(self) -> None:
        with self.lock:
            for buf in self.buffers.values():
                buf.clear()
            self.verdicts.clear()
            self.origins.clear()
            self.invalid = 0
            self.legacy = 0
            self.counter = SeqCounter()
            for buf in self.buffers.values():
                buf.counter = self.counter
                buf.last_seq = 0

    @property
    def last_seq(self) -> int:
        return self.counter.value


# ---------------------------------------------------------------------------- 증적 기록·복원

def session_id_for(pid: int, ts: float | None = None) -> str:
    """`hk-<YYYYmmdd-HHMMSS>-<pid>`."""
    stamp = datetime.fromtimestamp(ts if ts is not None else time.time()).strftime("%Y%m%d-%H%M%S")
    return f"hk-{stamp}-{int(pid)}"


def unique_session_id(evidence_dir: str | os.PathLike[str] | None, pid: int, ts: float | None = None, *,
                      taken: Iterable[str] = ()) -> str:
    """session_id_for 와 같은 형식이되, 같은 초에 같은 pid 로 다시 만든 세션(빠른 재시작)이 기존 디렉터리·사용한 id 와 겹치면
    `-2`, `-3` … 접미사를 붙여 고유하게 만든다 (세션 디렉터리·seq 참조 혼합 방지)."""
    base = session_id_for(pid, ts)
    used = set(taken)
    root = Path(evidence_dir) / "hooks" if evidence_dir else None
    candidate, n = base, 1
    while candidate in used or (root is not None and (root / candidate).exists()):
        n += 1
        candidate = f"{base}-{n}"
    return candidate


def is_session_id(text: Any) -> bool:
    """후킹 세션 id 형식(hk-YYYYmmdd-HHMMSS-pid[-n]) 여부. 경로 구분자·상대 경로가 섞인 값은 거부한다."""
    return isinstance(text, str) and bool(SESSION_ID_RX.match(text))


def session_dir(evidence_dir: str | os.PathLike[str] | None, session: str) -> Path | None:
    """`evidence_dir/hooks/<session>` (id 형식이 맞고 hooks/ 바로 아래로 해석될 때만). 그 밖에는 None."""
    if not evidence_dir or not is_session_id(session):
        return None
    root = (Path(evidence_dir) / "hooks").resolve()
    directory = (root / session).resolve()
    if directory.parent != root:
        return None
    return directory


def evidence_session_id(path: Any) -> str | None:
    """증적 상대 경로 `hooks/<세션>/…` 의 세션 id. 다른 경로·형식이 맞지 않는 값은 None."""
    if not isinstance(path, str):
        return None
    parts = path.replace("\\", "/").lstrip("/").split("/")
    return parts[1] if len(parts) > 2 and parts[0] == "hooks" and is_session_id(parts[1]) else None


class RateGate:
    """스크립트별 토큰 버킷 (초당 rate 건, 순간 burst 건). allow(key, now) → 통과 여부. 시계는 호출자가 넘긴다 (단조 초)."""

    def __init__(self, rate: float = HOOK_EVENT_RATE, burst: float | None = None) -> None:
        self.rate = float(rate)
        self.burst = float(burst if burst is not None else rate * 2)
        self._state: dict[str, tuple[float, float]] = {}      # key → (남은 토큰, 마지막 갱신 시각)

    def allow(self, key: str, now: float) -> bool:
        tokens, last = self._state.get(key, (self.burst, now))
        tokens = min(self.burst, tokens + max(0.0, now - last) * self.rate)
        if tokens < 1.0:
            self._state[key] = (tokens, now)
            return False
        self._state[key] = (tokens - 1.0, now)
        return True

    def reset(self) -> None:
        self._state.clear()


def safe_file_name(name: str) -> str:
    """파일 증적 이름 정리: 허용 문자만, 실행형 확장자는 .txt 추가."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(name))[:80].strip("._") or "file"
    lower = cleaned.lower()
    if any(lower.endswith(ext) for ext in UNSAFE_FILE_EXTENSIONS):
        cleaned += ".txt"
    return cleaned


def to_posix_rel(evidence_dir: str | os.PathLike[str] | None, path: str | os.PathLike[str]) -> str:
    p = Path(path)
    if evidence_dir:
        try:
            rel = os.path.relpath(str(p), str(evidence_dir))
        except ValueError:
            rel = None
        if rel is not None and Path(rel).parts and Path(rel).parts[0] != "..":
            return PurePosixPath(*Path(rel).parts).as_posix()
    parent = p.parent.name
    return PurePosixPath(parent, p.name).as_posix() if parent else PurePosixPath(p.name).as_posix()


class SessionWriter:
    """세션 증적 디렉터리 `evidence_dir/hooks/<session_id>/` 기록기 (evidence_dir 가 없으면 아무것도 쓰지 않는다).

    <script>.jsonl (mask_event 를 거친 이벤트 1줄씩, 중복 병합과 이벤트에 실리지 않은 폐기 수는 evidence_count 줄, 이월한 파일은 evidence_path 줄), <script>.log,
    <script>/<seq:06d>_<name>, crash_<ts>.txt (≤ 1 MiB), session.json (schema xraygun.hooks/1). jsonl 은 1초 또는 200줄마다 flush 한다.
    """

    def __init__(self, evidence_dir: str | os.PathLike[str] | None, session_id: str, *, monotonic: Callable[[], float] = time.monotonic,
                 max_bytes: int = JSONL_MAX_BYTES, files_max_bytes: int = FILES_MAX_BYTES) -> None:
        self.evidence_dir = Path(evidence_dir) if evidence_dir else None
        self.session_id = session_id
        self.root: Path | None = (self.evidence_dir / "hooks" / session_id) if self.evidence_dir else None
        self._monotonic = monotonic
        self._pending: dict[str, list[str]] = {}
        self._pending_lines = 0
        self._last_flush = monotonic()
        self._count_marks: dict[int, int] = {}
        self._count_dirty: dict[int, HookEvent] = {}      # 마지막 evidence_count 기록 뒤 count 가 바뀐 병합 이벤트 (seq → 이벤트, D5)
        self._count_written: dict[int, int] = {}          # seq → 마지막으로 기록한 count
        self._drops: dict[str, tuple[int, int]] = {}      # 스크립트 → 누적 (폐기 수, 그중 호스트 상한)
        self._drops_dirty: set[str] = set()               # 누적 폐기 수를 아직 기록하지 않은 스크립트
        self.files: list[str] = []
        self.lock = threading.Lock()
        self._io_lock = threading.Lock()          # 파일 쓰기 직렬화 (루프의 주기 flush 와 다른 스레드의 강제 flush)
        self.max_bytes = int(max_bytes)
        self.files_max_bytes = int(files_max_bytes)
        self._sizes: dict[str, int] = {}          # 파일 이름 → 현재 크기 (첫 기록 시 디스크 크기에서 시작)
        self._files_bytes = 0
        self._copied_bytes = 0                    # 이월하면서 복사한 파일 합계 (새 파일 증적의 _files_bytes 와 별도)
        self.capped: set[str] = set()             # 상한에 도달해 기록을 멈춘 파일 이름 (files = 파일 증적 합계, copied = 이월 복사 합계)
        self.on_cap: Callable[[str], None] | None = None
        if self.root is not None:
            try:
                self.root.mkdir(parents=True, exist_ok=True)
            except OSError:
                self.root = None

    @property
    def enabled(self) -> bool:
        return self.root is not None

    def relpath(self, path: Path) -> str:
        return to_posix_rel(self.evidence_dir, path)

    @property
    def rel_dir(self) -> str:
        return f"hooks/{self.session_id}"

    def jsonl_path(self, script: str) -> str:
        return f"{self.rel_dir}/{script}.jsonl"

    def has_jsonl(self, script: str) -> bool:
        """<script>.jsonl 이 디스크에 있는지 (대기 중인 줄이 있으면 먼저 기록)."""
        if self.root is None:
            return False
        with self.lock:
            pending = bool(self._pending.get(script))
        if pending:
            self.flush(force=True)
        return (self.root / f"{script}.jsonl").is_file()

    def _cap(self, filename: str) -> None:
        if filename in self.capped:
            return
        self.capped.add(filename)
        callback = self.on_cap
        if callback is not None:
            try:
                callback(filename)
            except Exception:  # noqa: BLE001 - 기록 경로는 통지 실패로 멈추지 않는다
                pass

    def _room(self, filename: str, add: int) -> bool:
        """파일 크기 상한(max_bytes) 안에서 add 바이트를 더 쓸 수 있으면 크기를 예약하고 True."""
        assert self.root is not None
        size = self._sizes.get(filename)
        if size is None:
            try:
                size = (self.root / filename).stat().st_size
            except OSError:
                size = 0
        if size + add > self.max_bytes:
            self._sizes[filename] = size
            self._cap(filename)
            return False
        self._sizes[filename] = size + add
        return True

    def write_session_json(self, info: dict[str, Any]) -> None:
        if self.root is None:
            return
        data = {"schema": SESSION_SCHEMA, **info}
        try:
            tmp = self.root / "session.json.tmp"
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
            os.replace(tmp, self.root / "session.json")
        except OSError:
            return

    def read_session_json(self) -> dict[str, Any] | None:
        if self.root is None:
            return None
        return read_session_info(self.root)

    def append(self, event: HookEvent) -> None:
        if self.root is None:
            return
        self._queue_line(event.script, event.to_dict())
        self.flush()

    def _queue_line(self, script: str, data: dict[str, Any]) -> None:
        line = json.dumps(data, ensure_ascii=False, default=str)
        with self.lock:
            self._pending.setdefault(script, []).append(line)
            self._pending_lines += 1

    def path_line(self, event: HookEvent) -> None:
        """이미 기록한 file 이벤트의 경로가 바뀌었음을 `{"kind": "evidence_path", "ref": seq, "path": p}` 줄로 남긴다 (파일 증적 이월)."""
        if self.root is None:
            return
        self._queue_line(event.script, {"kind": "evidence_path", "ref": event.seq, "path": event.path})
        self.flush()

    def _queue_count_line(self, event: HookEvent) -> None:
        self._count_written[event.seq] = event.count
        self._count_dirty.pop(event.seq, None)
        callers = {"callers": event.extra["callers"]} if event.extra.get("callers") else {}
        self._queue_line(event.script, {"kind": "evidence_count", "ref": event.seq, "count": event.count, "last_ts": event.last_ts, **callers,
                                        **self._drop_fields(event.script)})

    def _drop_fields(self, script: str) -> dict[str, int]:
        """evidence_count 줄에 싣는 스크립트의 누적 폐기 수 (0 은 생략)."""
        self._drops_dirty.discard(script)
        dropped, host = self._drops.get(script, (0, 0))
        return {k: n for k, n in (("dropped", dropped), ("host_dropped", host)) if n > 0}

    def drop_update(self, script: str, dropped: int, host_dropped: int = 0) -> None:
        """스크립트의 누적 폐기 수를 받아 둔다. 병합 이벤트에 실려 오거나 호스트가 버린 폐기는 이벤트 줄에 남지 않으므로 누적값을 evidence_count
        줄에 싣고, 그런 줄이 없으면 flush_counts() 가 `{"kind": "evidence_count", "ref": 0, "count": 0, "dropped": n}` 줄을 남긴다."""
        if self.root is not None and self._drops.get(script, (0, 0)) != (dropped, host_dropped):
            self._drops[script] = (int(dropped), int(host_dropped))
            self._drops_dirty.add(script)

    def count_line(self, event: HookEvent) -> None:
        """count 를 바로 기록하는 evidence_count 줄 (병합 가져오기처럼 count 가 한 번에 늘어난 경우)."""
        if self.root is None:
            return
        self._count_marks[event.seq] = max(self._count_marks.get(event.seq, 0), event.count // COUNT_LINE_EVERY)
        self._queue_count_line(event)
        self.flush()

    def count_update(self, event: HookEvent) -> None:
        """중복 병합: count 가 100 단위를 넘으면 바로 `{"kind": "evidence_count", "ref": seq, "count": n}` 줄을 남기고, 그 사이의 변화는
        flush_counts() (10초 주기·세션 종료) 가 기록한다 → 재시작 뒤 복원된 count 가 마지막 100 단위로 깎이지 않는다 (D5)."""
        if self.root is None:
            return
        self._count_dirty[event.seq] = event
        mark = event.count // COUNT_LINE_EVERY
        if mark <= 0 or self._count_marks.get(event.seq, 0) >= mark:
            return
        self._count_marks[event.seq] = mark
        self._queue_count_line(event)
        self.flush()

    def flush_counts(self) -> None:
        """마지막 기록 뒤 count 가 바뀐 병합 이벤트마다, 누적 폐기 수만 바뀐 스크립트마다 evidence_count 줄 1개 (주기 호출·close)."""
        if self.root is None or not (self._count_dirty or self._drops_dirty):
            return
        dirty, self._count_dirty = self._count_dirty, {}
        for seq, event in dirty.items():
            if self._count_written.get(seq) != event.count:
                self._queue_count_line(event)
        for script in sorted(self._drops_dirty):
            self._queue_line(script, {"kind": "evidence_count", "ref": 0, "count": 0, **self._drop_fields(script)})
        self.flush(force=True)

    def log_line(self, script: str, level: str, text: str, ts: float | None = None) -> None:
        """`[시각] level: 메시지` 1줄. 앱 메시지의 줄바꿈은 \\n·\\r 표기로 바꿔 한 메시지가 여러 로그 줄(위조 시각·수준)로 보이지 않게 한다 (SEC-G6)."""
        if self.root is None:
            return
        stamp = _iso(ts / 1000 if ts and ts > 1e11 else ts)
        line = f"[{stamp}] {level}: {single_line(text)}\n"
        filename = f"{script}.log"
        with self._io_lock:
            if not self._room(filename, len(line.encode("utf-8", "backslashreplace"))):
                return
            try:
                with open(self.root / filename, "a", encoding="utf-8", errors="backslashreplace", newline="\n") as f:
                    f.write(line)
            except OSError:
                return

    def flush(self, force: bool = False) -> None:
        if self.root is None:
            return
        with self.lock:
            due = force or self._pending_lines >= FLUSH_LINES or (self._monotonic() - self._last_flush) >= FLUSH_INTERVAL_S
            if not due or not self._pending_lines:
                if due:
                    self._last_flush = self._monotonic()
                return
            pending, self._pending = self._pending, {}
            self._pending_lines = 0
            self._last_flush = self._monotonic()
        with self._io_lock:
            for script, lines in pending.items():
                filename = f"{script}.jsonl"
                kept: list[str] = []
                for line in lines:                       # 상한(max_bytes)까지만 기록, 넘는 줄은 버퍼에만 남는다
                    if not self._room(filename, len(line.encode("utf-8", "backslashreplace")) + 1):
                        break
                    kept.append(line)
                if not kept:
                    continue
                try:
                    # backslashreplace: 마스킹이 서로게이트를 표기로 바꾸므로 정상 경로에서는 쓰이지 않지만, 부호화 불가 문자 1개가
                    # 같은 flush 의 다른 스크립트 줄까지 버리게 두지 않는다 (SEC-G2)
                    with open(self.root / filename, "a", encoding="utf-8", errors="backslashreplace", newline="\n") as f:
                        f.write("\n".join(kept) + "\n")
                except (OSError, ValueError):
                    continue

    def save_file(self, event: HookEvent, data: bytes, *, max_bytes: int, markers: Any = None, mode: str = "full") -> str | None:
        """file 종류 저장 → evidence_dir 기준 POSIX 상대 경로. 텍스트 파일은 mask_text(mode) 를 거친다. 상한 초과(파일 1개 max_bytes, 세션 합계 files_max_bytes)·기록 실패는 None."""
        if self.root is None or data is None:
            return None
        if len(data) > max_bytes:
            return None
        with self._io_lock:
            if self._files_bytes + len(data) > self.files_max_bytes:
                self._cap("files")
                return None
            self._files_bytes += len(data)
        name = safe_file_name(event.name or "file")
        directory = self.root / event.script
        try:
            directory.mkdir(parents=True, exist_ok=True)
            path = directory / f"{event.seq:06d}_{name}"
            if event.mime and TEXT_MIME_RX.match(event.mime):
                text = data.decode("utf-8", errors="replace")
                path.write_bytes(mask_text(text, markers, mode).encode("utf-8"))   # 앱이 만든 줄바꿈 유지 (Windows 의 \n 변환 없음)
            else:
                path.write_bytes(data)
        except OSError:
            return None
        rel = self.relpath(path)
        self.files.append(rel)
        return rel

    def adopt_files(self, events: Iterable[HookEvent]) -> dict[int, str]:
        """다른 세션 디렉터리에 저장된 file 증적을 이 세션으로 이월한다 → {seq: 새 상대 경로}. 이벤트는 바꾸지 않는다 (워커 스레드용).

        하드 링크를 우선 쓰고(디스크 추가 사용 없음), 링크가 안 되는 파일 시스템이면 세션당 files_max_bytes 까지 복사한다. 원본이 없거나 이월하지
        못한 이벤트는 결과에서 빠져 기존 경로를 유지한다 (그 원본 세션은 정리에서 제외된다: file_evidence_sessions)."""
        moved: dict[int, str] = {}
        if self.root is None:
            return moved
        for event in events:
            sid = evidence_session_id(event.path) if event.kind == "file" else None
            origin = session_dir(self.evidence_dir, sid) if sid and sid != self.session_id else None
            if origin is None:
                continue
            directory = self.root / event.script
            target = directory / f"{event.seq:06d}_{safe_file_name(event.name or 'file')}"
            try:
                source = (self.evidence_dir / event.path).resolve()          # type: ignore[operator]
                if not source.is_relative_to(origin) or not source.is_file() or directory.resolve().parent != self.root.resolve():
                    continue
                directory.mkdir(parents=True, exist_ok=True)
            except (OSError, ValueError):
                continue
            try:
                os.link(source, target)
            except FileExistsError:
                continue
            except (OSError, NotImplementedError):
                try:
                    size = source.stat().st_size
                    if self._copied_bytes + size > self.files_max_bytes:
                        self._cap("copied")
                        continue
                    shutil.copyfile(source, target)
                    self._copied_bytes += size
                except OSError:
                    target.unlink(missing_ok=True)
                    continue
            moved[event.seq] = self.relpath(target)
        self.files.extend(moved.values())
        return moved

    def save_crash(self, summary: str | None, report: str | None, ts: float | None = None, *, markers: Any = None,
                   mode: str = "full") -> str | None:
        """crash_<ts>.txt: 요약과 frida 크래시 보고(레지스터·백트레이스·메모리 덤프)를 다른 증적과 같은 규칙(mask_text, mode)으로 저장한다
        (SEC-G9)."""
        if self.root is None:
            return None
        stamp = datetime.fromtimestamp(ts if ts is not None else time.time()).strftime("%Y%m%d-%H%M%S")
        path = self.root / f"crash_{stamp}.txt"
        head = mask_text(summary or "-", markers, mode)
        text = mask_text((report or "")[:CRASH_FILE_MAX], markers, mode)
        body = (f"summary: {head}\n\n" + text).encode("utf-8", "backslashreplace")[:CRASH_FILE_MAX]
        try:
            path.write_bytes(body)
        except OSError:
            return None
        return self.relpath(path)

    def close(self) -> None:
        self.flush_counts()
        self.flush(force=True)


def read_session_info(directory: Path) -> dict[str, Any] | None:
    path = directory / "session.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    data["_dir"] = str(directory)
    data["_id"] = directory.name
    return data


def referenced_sessions(path: str | os.PathLike[str]) -> set[str]:
    """엔진 상태 파일이 참조하는 후킹 세션 id: 지정 증적·점검 결과·메모 등 본문에 나오는 것 전부 (지정·해제 기록인 history 는 제외).
    파일이 없으면 빈 집합, 읽거나 해석하지 못하면 예외 (참조를 모르는 상태와 참조가 없는 상태를 구분한다)."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return set()
    if not isinstance(data, dict) or not isinstance(data.get("items"), dict):
        raise ValueError("상태 파일에 items 매핑 없음")
    for state in data["items"].values():
        if isinstance(state, dict):
            state.pop("history", None)
    return set(_SESSION_REF_RX.findall(json.dumps(data)))


def list_sessions(evidence_dir: str | os.PathLike[str] | None) -> list[dict[str, Any]]:
    """evidence_dir/hooks/*/session.json 목록 (시작 시각 내림차순, 없는 것은 디렉터리 mtime)."""
    if not evidence_dir:
        return []
    root = Path(evidence_dir) / "hooks"
    if not root.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for d in root.iterdir():
        if not d.is_dir() or not d.name.startswith("hk-"):
            continue
        info = read_session_info(d)
        if info is None:
            try:
                info = {"_dir": str(d), "_id": d.name, "started": _iso(d.stat().st_mtime), "package": None, "device": {}}
            except OSError:
                continue
        out.append(info)
    return sorted(out, key=lambda info: session_started(info) or 0.0, reverse=True)


def session_started(info: dict[str, Any]) -> float | None:
    """session.json 의 시작 시각 (epoch 초). 없거나 형식 오류이거나 플랫폼이 다루지 못하는 연도면 None."""
    try:
        return datetime.fromisoformat(str(info.get("started") or "")).timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def session_age_hours(info: dict[str, Any], now: float | None = None) -> float | None:
    started = session_started(info)
    return None if started is None else max(0.0, ((now if now is not None else time.time()) - started) / 3600.0)


def has_file_evidence(directory: str | os.PathLike[str]) -> bool:
    """세션 디렉터리에 file 증적(`<스크립트>/<seq>_<이름>`)이 있는지. 읽지 못하면 있는 것으로 본다."""
    try:
        return any(entry.is_dir() and any(entry.iterdir()) for entry in Path(directory).iterdir())
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _moved_path(raw: Any) -> tuple[int, str] | None:
    """evidence_path 줄(SessionWriter.path_line)이면 (이벤트 seq, 새 경로)."""
    if not isinstance(raw, dict) or raw.get("kind") != "evidence_path" or not isinstance(raw.get("ref"), int) or not isinstance(raw.get("path"), str):
        return None
    return raw["ref"], raw["path"]


def file_evidence_sessions(directory: str | os.PathLike[str]) -> set[str]:
    """세션 jsonl 의 file 이벤트가 가리키는 다른 세션 id (파일을 이월하지 않던 버전이 만든 세션, 이월하지 못한 파일). 읽지 못하면 OSError."""
    directory = Path(directory)
    out: set[str] = set()
    for path in directory.glob("*.jsonl"):
        paths: dict[int, Any] = {}                       # seq → 마지막으로 기록된 경로
        with open(path, "rb", buffering=1 << 20) as f:   # 세션마다 수 MB: 읽기 횟수를 줄이고 file·evidence_path 줄만 해석한다
            for line in f:
                if b'"kind": "file"' not in line and b'"kind": "evidence_path"' not in line:
                    continue
                try:
                    raw = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                moved = _moved_path(raw)
                if moved is not None:
                    paths[moved[0]] = moved[1]
                elif isinstance(raw, dict) and raw.get("kind") == "file" and isinstance(raw.get("seq"), int):
                    paths[raw["seq"]] = raw.get("path")
        out |= {sid for sid in map(evidence_session_id, paths.values()) if sid is not None and sid != directory.name}
    return out


def prune_sessions(evidence_dir: str | os.PathLike[str] | None, keep: int = HOOK_SESSIONS_KEEP, *, exclude: Iterable[str] = ()) -> list[str]:
    """오래된 세션 디렉터리 정리: 최신 keep 개와 exclude 의 세션(지정 증적·복원에 쓰이는 세션, D3)만 남긴다. 삭제한 세션 id 목록."""
    protected = set(exclude)
    removed: list[str] = []
    for info in list_sessions(evidence_dir)[max(1, int(keep)):]:
        sid = str(info.get("_id"))
        if sid in protected:
            continue
        try:
            shutil.rmtree(info["_dir"])
            removed.append(sid)
        except OSError:
            continue
    return removed


def iter_jsonl_events(path: Path, seq: int) -> HookEvent | None:
    """`<script>.jsonl` 에서 seq 의 이벤트 1개 (evidence_count 줄 제외, 이월한 파일은 evidence_path 줄의 경로). 줄 단위로 읽어 파일 전체를
    메모리에 올리지 않는다 (D7)."""
    needle_a, needle_b = f'"seq": {seq},', f'"seq": {seq}}}'
    found: HookEvent | None = None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                wanted = (needle_a in line or needle_b in line) if found is None else '"evidence_path"' in line
                if not wanted:
                    continue
                try:
                    raw = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(raw, dict):
                    continue
                if found is None and raw.get("seq") == seq and raw.get("kind") != "evidence_count":
                    found = HookEvent.from_dict(raw)
                    if found.kind != "file":
                        return found
                moved = _moved_path(raw)
                if found is not None and moved is not None and moved[0] == seq:
                    found.path = moved[1]
    except OSError:
        return found
    return found


_SEQ_RX = re.compile(r'"seq": ?(\d{1,18})')
_NOTE_LINE_NEEDLE = '"evidence_'                  # 앞선 이벤트를 고치는 줄: evidence_count, evidence_path


def replay_session(session_dir: str | os.PathLike[str], buffers: BufferSet, *, new_session: str | None = None,
                   markers: Any = None, scripts: Iterable[str] | None = None, mode: str = "full") -> dict[str, Any]:
    """`<session>/<script>.jsonl` 을 버퍼에 재생 (restored=True, seq 는 복원 최대값 위로 이어짐, 중복표 재구성).

    파일은 줄 단위로 흘려 읽고 스크립트별로 seq 가 큰 max_events 줄만 seq 순으로 해석·정리(mask_event, mode)·추가한다 (앞선 이벤트는 링
    버퍼에서 어차피 밀려난다. 가져오기 도중의 실시간 이벤트처럼 줄 순서와 seq 순서가 다를 수 있다): 64 MiB 파일도 전체 파싱·메모리 적재 없이 복원된다 (D7). evidence_count·evidence_path 줄은 파일 전체에서 모아 해당 원 seq 의
    count·다른 호출부·경로로 반영한다. 폐기 수는 재생한 이벤트에 실린 합과 evidence_count 줄의 누적값 중 큰 값이다 (누적값이 없는 이전 파일은 합 그대로). 반환 {"events": n, "max_seq": m, "scripts": [...], "files": [...], "per_script": {스크립트: 새 이벤트 수},
    "merged_seqs": [...]} (merged_seqs 는 기존 버퍼 이벤트에 병합되어 count 만 늘어난 이벤트의 seq).
    """
    directory = Path(session_dir)
    wanted = set(scripts) if scripts is not None else None
    count = 0
    max_seq = 0
    names: list[str] = []
    files: list[str] = []
    per_script: dict[str, int] = {}
    merged_seqs: list[int] = []
    tail_len = max(1, int(getattr(buffers, "max_events", 0) or 0)) if getattr(buffers, "max_events", 0) else None
    for path in sorted(directory.glob("*.jsonl")):
        script = path.name[:-6]
        if wanted is not None and script not in wanted:
            continue
        tail: list[tuple[int, int, str]] = []            # (seq, 줄 번호, 줄) 최소 힙
        seq = 0
        counts: dict[int, tuple[int, Any]] = {}
        paths: dict[int, str] = {}
        callers: dict[int, list[Any]] = {}
        total_dropped = total_host = on_events = 0        # 기록된 누적 폐기 수(그중 호스트 상한), 재생한 이벤트에 실린 합
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for number, line in enumerate(f):
                    if _NOTE_LINE_NEEDLE in line:
                        try:
                            raw = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(raw, dict) and raw.get("kind") == "evidence_count":
                            try:
                                ref, n = int(raw.get("ref") or 0), int(raw.get("count") or 0)
                            except (TypeError, ValueError):
                                continue
                            total_dropped = max(total_dropped, payload_dropped(raw))
                            total_host = max(total_host, payload_dropped({"dropped": raw.get("host_dropped")}))
                            if isinstance(raw.get("callers"), list):
                                callers[ref] = raw["callers"]
                            prev = counts.get(ref)
                            if prev is None or n >= prev[0]:
                                counts[ref] = (n, raw.get("last_ts") or (prev[1] if prev else None))
                            continue
                        moved = _moved_path(raw)
                        if moved is not None:
                            paths[moved[0]] = moved[1]
                            continue
                    if line.strip():
                        found = _SEQ_RX.search(line)
                        seq = int(found.group(1)) if found else seq
                        push = heapq.heappush if tail_len is None or len(tail) < tail_len else heapq.heappushpop
                        push(tail, (seq, number, line))
        except OSError:
            continue
        names.append(script)
        for _seq, _number, line in sorted(tail):
            try:
                raw = json.loads(line)
            except ValueError:
                continue
            if not isinstance(raw, dict) or raw.get("kind") in ("evidence_count", "evidence_path"):
                continue
            ev = HookEvent.from_dict(raw)
            ev.script = script               # 파일 이름이 기준: 줄 안의 값은 경로 조각일 수 있다
            ev.restored = True
            original_seq = ev.seq
            recorded = counts.get(original_seq)
            if recorded is not None:
                ev.count = max(int(ev.count or 1), int(recorded[0]))
                if recorded[1]:
                    ev.last_ts = recorded[1]
            if original_seq in callers:
                ev.extra["callers"] = callers[original_seq]
            on_events += payload_dropped(ev.extra)
            ev.path = paths.get(original_seq, ev.path)
            ev.seq = 0                       # 버퍼 전역 seq 로 다시 번호를 매긴다 → 참조는 새 세션 기준 (원 참조는 원 세션 jsonl 로 조회)
            ev.session = None                # 새 세션 id (부착 전이면 부착 시 기록)
            mask_event(ev, markers, mode)
            stored, merged = buffers.add(ev, session=new_session)
            if merged:
                if stored.seq not in merged_seqs:
                    merged_seqs.append(stored.seq)
                continue
            buffers.origins[stored.seq] = f"{directory.name}:{original_seq}"
            count += 1
            per_script[stored.script] = per_script.get(stored.script, 0) + 1
            max_seq = max(max_seq, stored.seq)
            if stored.kind == "file" and stored.path:
                files.append(stored.path)
        missing = max(total_dropped - on_events, total_host)
        if missing > 0:
            buffers.note_dropped(script, missing, host=total_host)
    return {"events": count, "max_seq": max_seq, "scripts": names, "files": files, "per_script": per_script, "merged_seqs": merged_seqs}


def compute_skew_ms(device_now_ms: float, host_now_ms: float) -> int:
    """기기 시각(deviceNow, ms) − 호스트 수신 시각(ms)."""
    return int(round(float(device_now_ms) - float(host_now_ms)))


# ---------------------------------------------------------------------------- 라우팅

class Router:
    """판정 메시지(finding/verdict) → 엔진 trigger_checks (항목별 2초 디바운스). 바인딩표 script → {(item, spec)}.

    trigger(item_id, names, by), log(msg, level), is_locked(item_id), item_status(item_id) 는 서비스가 주입한다 (루프 스레드 호출).
    schedule(delay, fn) 는 디바운스 타이머(기본 loop.call_later) 이며 테스트에서 수동 스케줄러로 바꿀 수 있다.
    """

    def __init__(self, *, trigger: Callable[[str, set[str], str], None], log: Callable[[str, str], None],
                 is_locked: Callable[[str], bool] | None = None, item_status: Callable[[str], str] | None = None,
                 schedule: Callable[[float, Callable[[], None]], Any] | None = None, debounce: float = 2.0) -> None:
        self.trigger = trigger
        self.log = log
        self.is_locked = is_locked or (lambda item_id: False)
        self.item_status = item_status or (lambda item_id: "")
        self.schedule = schedule
        self.debounce = float(debounce)
        self.bindings: dict[str, set[tuple[str, str]]] = {}
        self.pending: dict[str, set[str]] = {}
        self.timers: dict[str, Any] = {}
        self.logged_once: set[tuple[str, str]] = set()

    def set_bindings(self, mapping: dict[str, Iterable[tuple[str, str]]]) -> None:
        self.bindings = {script: set(pairs) for script, pairs in mapping.items()}

    def bind(self, script: str, item_id: str, spec_name: str) -> None:
        self.bindings.setdefault(script, set()).add((item_id, spec_name))

    def items_for(self, script: str) -> set[str]:
        return {item for item, _spec in self.bindings.get(script, set())}

    def bound_items(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for pairs in self.bindings.values():
            for item, spec in pairs:
                out.setdefault(item, set()).add(spec)
        return out

    def _log_once(self, key: tuple[str, str], msg: str, level: str = "warn") -> None:
        if key in self.logged_once:
            return
        self.logged_once.add(key)
        self.log(msg, level)

    def _schedule(self, delay: float, fn: Callable[[], None]) -> Any:
        if self.schedule is not None:
            return self.schedule(delay, fn)
        try:
            loop = __import__("asyncio").get_running_loop()
        except RuntimeError:
            fn()
            return None
        return loop.call_later(delay, fn)

    def on_event(self, event: HookEvent, header_items: Iterable[str] = ()) -> list[str]:
        """finding/verdict 도착 → 바인딩된 (항목, 스펙) 에 디바운스 트리거 예약. 예약·즉시 처리된 항목 id 목록을 돌려준다."""
        if event.kind not in ("finding", "verdict"):
            return []
        targets = list(event.items) if event.items else ([event.item] if event.item else list(header_items))
        touched: list[str] = []
        pairs = self.bindings.get(event.script, set())
        for item in targets:
            specs = {spec for (bound_item, spec) in pairs if bound_item == item}
            if not specs:
                self._log_once(("unbound", f"{item}:{event.script}"),
                               f"미연결 항목 {item} ({event.script}) → autobind 비활성 또는 체크리스트 스펙 없음, 로그로만 기록")
                continue
            if self.item_status(item) == "na":
                continue
            if self.is_locked(item):
                self._log_once(("locked", item), f"잠금 항목 {item} → 후킹 관측은 버퍼에만 축적, 판정 미변경")
                continue
            touched.append(item)
            if item in self.pending:
                self.pending[item] |= specs
                continue
            self.pending[item] = set(specs)
            self.timers[item] = self._schedule(self.debounce, lambda item=item: self._fire(item))
        return touched

    def _fire(self, item: str, by: str = "hook") -> None:
        names = self.pending.pop(item, set())
        self.timers.pop(item, None)
        if names:
            self.trigger(item, set(names), by)

    def session_end(self, by: str = "hook-end") -> list[str]:
        """세션 종료: 디바운스 대기분을 비우고 바인딩된 모든 항목을 by=hook-end 로 즉시 트리거."""
        for item, timer in list(self.timers.items()):
            cancel = getattr(timer, "cancel", None)
            if callable(cancel):
                cancel()
        self.timers.clear()
        self.pending.clear()
        fired: list[str] = []
        for item, specs in sorted(self.bound_items().items()):
            if self.item_status(item) == "na" or self.is_locked(item):
                continue
            self.trigger(item, set(specs), by)
            fired.append(item)
        return fired

    def reset_item(self, item_id: str) -> None:
        timer = self.timers.pop(item_id, None)
        cancel = getattr(timer, "cancel", None)
        if callable(cancel):
            cancel()
        self.pending.pop(item_id, None)
        self.logged_once = {k for k in self.logged_once if not (k[0] == "locked" and k[1] == item_id)
                            and not (k[0] == "unbound" and k[1].startswith(f"{item_id}:"))}


__all__ = ["SCHEMA", "SESSION_SCHEMA", "KINDS", "STATUSES", "LOG_LEVELS", "PROGRESS_PHASES", "COUNT_KEYS", "UNSAFE_FILE_EXTENSIONS",
           "SKEW_WARN_MS", "HOOK_SESSIONS_KEEP", "INIT_POST_TYPE", "EXTRA_PATTERNS", "MASK_PATTERNS", "HookEvent", "SessionSignals",
           "BufferSnapshot", "ParsedMessage", "mask_text", "mask_event", "normalize_markers", "parse_message", "SeqCounter", "dedupe_key",
           "ScriptBuffer", "BufferSet", "session_id_for", "safe_file_name", "to_posix_rel", "SessionWriter", "read_session_info",
           "list_sessions", "session_started", "session_age_hours", "evidence_session_id", "has_file_evidence", "file_evidence_sessions",
           "referenced_sessions", "prune_sessions", "replay_session", "compute_skew_ms", "Router", "SECRET_KEY_WORDS",
           "JSONL_MAX_BYTES", "FILES_MAX_BYTES", "HOOK_EVENT_RATE", "APP_EVENT_KINDS", "SESSION_ID_RX", "unique_session_id", "is_session_id",
           "session_dir", "RateGate", "DROPPED_TYPE", "CALLERS_MAX", "event_caller", "payload_dropped", "TEXT_UNSAFE_RX", "TS_FUTURE_SLACK_MS", "copy_event", "iter_jsonl_events"]
