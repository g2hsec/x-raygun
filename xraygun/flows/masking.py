"""수집 시점 파생·마스킹 (DESIGN §6.4, derive-then-mask).

저장값의 형태는 traffic.mask_mode 가 정한다. off(기본)는 원문 저장: 태그·토큰 키·마커 라벨·민감 패턴·JWT 정보는 아래 full 규칙으로 가린
사본에서 판정하고, 헤더·URL·본문·오류 문구·WebSocket 표본과 sensitive_hits 발췌에는 원문을 쓴다. full·partial 은 아래 규칙으로 가린 값을 저장한다.

- 헤더: MASKED_HEADERS 와 sensitive_name() 이 strong 으로 보는 이름 → 스킴 유지, 비밀값 <masked:N>; set-cookie 는 속성(Secure/HttpOnly/
  SameSite 등)을 남기고 값만 가린다. 자격증명 헤더의 입력 마커(Basic 자격증명 base64 해제 포함)는 마스킹 전에 판정한다. 그 밖의 헤더 값은
  JWT·URL(Referer·Location·Link·Refresh 등, 값 안의 절대 URL 포함)·마커·민감 패턴 순으로 가린다.
- URL/쿼리: TOKEN_PARAM_RX 키의 값 → <masked:N> (태그 token_in_url 은 마스킹 전에 결정, 값에 입력 마커가 있으면 <marker:k>),
  20자 이상 base64url·JWT 경로 구간 → <masked:N>, userinfo 전체, 프래그먼트의 토큰 키 값.
- 본문: 입력 마커(pii_markers) → <marker:k> (원문·URL 디코딩·JSON 이스케이프 해제·base64 변형·폼 값 URL 디코딩 후 base64 모두 비교),
  SENSITIVE_JSON_KEY_RX 키의 JSON/폼 값 마스킹, 민감 패턴(SENSITIVE_PATTERNS + 이메일·국제 전화번호·광고 식별자) 구간 마스킹 →
  sensitive_hits.
- JWT(JWS·JWE): 헤더·클레임이 JSON 으로 해석되는 토큰은 어디에 있든 full 은 전체 <masked:N>, partial 은 헤더·클레임 길이 비례 마스킹 +
  서명 <masked:N> (서명 원문은 저장하지 않음), 헤더·클레임에 입력 마커가 있으면 토큰 전체 <marker:k>.
- 바이너리 본문은 텍스트로 저장하지 않고(<binary N bytes>) scan_binary 가 켜져 있으면 출력 가능 구간만 검사해 '(binary 추출)' 접미사로 기록.
- JWT 정보(alg/exp/iat/aud/kid, 수명)는 마스킹 전에 추출하며 claims_text 는 partial 모드(OIDC 개인정보 클레임·마커·민감 패턴 마스킹
  후)와 off 모드(원문)에서만 남긴다. 오류 문구(error.msg)도 URL·JWT·마커·민감 패턴 마스킹 후 저장한다.
full·partial 에서는 마스킹되지 않은 원문이 Flow 에 들어가지 않는다.
"""
from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Iterable
from urllib.parse import SplitResult, parse_qsl, quote, unquote, unquote_plus, urlsplit, urlunsplit

from .. import known
from ..checks.adb import AFTER_TOKEN_START, SENSITIVE_PATTERNS, mask_json_lists, mask_match, mask_value, sensitive_name
from ..models import TEXT_CONTROL_CHARS_RX, escape_controls
from .model import (BINARY_NOTE, CONFIG_PATH_PATTERN, FORM_KEY_RX, JSON_KEY_RX, LEGACY_TLS_VERSIONS, MASK_MODES, PIN_BYPASS_GLOBS, TOKEN_PARAM_PATTERN,
                    UPDATE_RESPONSE_PATTERN, VERSION_FIELD_PATTERN, VERSION_PATH_PATTERN, WEBSOCKET_SAMPLE_LIMIT, Body, Flow, key_matches,
                    flow_id_for)

MASKED_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-access-token",
    "x-amz-security-token", "x-csrf-token", "x-xsrf-token", "x-session-id", "x-session-token", "x-refresh-token",
})
TOKEN_PARAM_RX = re.compile(TOKEN_PARAM_PATTERN)
# 토큰 키 자리에 오는 공개 API 키 형식: Google API 키(AIza + 35자), Mapbox 공개 토큰(pk.…), Stripe 공개 키(pk_live_/pk_test_).
# 값은 다른 토큰과 같이 다루고 키 이름만 flow.extra.public_key_params 에 남겨 flow.session 이 세션 토큰과 구분한다 (SEM-07).
PUBLIC_API_KEY_RX = re.compile(r"^(AIza[0-9A-Za-z_-]{35}|pk\.[A-Za-z0-9._-]{20,}|pk_(?:live|test)_[A-Za-z0-9]{10,})$")
SENSITIVE_JSON_KEY_RX = re.compile(r"(?i)(password|passwd|passphrase|pwd|pin|api[_-]?key|otp|secret|token|authorization|card|cvv|ssn|rrn|jumin|주민|계좌|비밀번호)")
# 단어 중간의 시작은 512자까지만 본다 (checks/adb.py 의 JWT 패턴과 같은 이유: 상대가 정하는 본문에서 길이의 제곱 시간 방지)
_JWT_HEAD = r"eyJ(?:" + AFTER_TOKEN_START + r"[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{8,512})"
JWT_RX = re.compile(_JWT_HEAD + r"\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?")
# JWS 헤더.클레임[.서명 | .<masked:N>(애드온 partial 모드가 서명만 가린 형태)], JWE 보호 헤더.암호화 키.IV.암호문.태그
_JWS_RX = re.compile(_JWT_HEAD + r"\.[A-Za-z0-9_-]{4,}(?:\.(?:<masked:(?P<sig_masked>\d+)>|(?P<sig>[A-Za-z0-9_-]*)))?")
_JWE_RX = re.compile(_JWT_HEAD + r"\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
# '=' 뒤(폼·쿼리 값 key=<base64>)도 토큰 시작으로 인정한다. 패딩 '=' 는 {0,2} 꼬리와 뒤쪽 경계가 처리한다.
BASE64_TOKEN_RX = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])")
# 값이 URL(절대 또는 상대 참조)인 헤더: 토큰 쿼리 키·마커·경로 구간을 URL 규칙으로 가린다
URL_HEADERS = frozenset({"referer", "location", "content-location", "link", "refresh", "origin"})
_URL_IN_TEXT_RX = re.compile(r"(?i)(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^\s<>\"'`]+")
# partial 모드 claims_text 에서 값 전체를 가리는 OIDC 표준·관용 개인정보 클레임 (PII_JSON_KEY_RX 와 함께 적용)
OIDC_PII_CLAIMS = frozenset({
    "name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "email", "phone_number", "birthdate", "address",
    "gender", "picture", "profile", "website", "locale", "zoneinfo", "upn", "unique_name", "username", "user_name", "login", "phone",
    "mobile", "birthday",
})
LONG_PATH_SEGMENT_RX = re.compile(r"^[A-Za-z0-9_-]{20,}$")
PLACEHOLDER_RX = re.compile(r"<(?:masked:\d+|marker:\d+(?: \([a-z0-9-]+\))?|binary \d+ bytes)>")
_KEY_WORD_RX = re.compile(r"[\w.\-]*")
_SCHEME_WORD_RX = re.compile(r"(?i)(?:bearer|basic|token|digest)\s")
_BLANKS_AND_QUOTES = " \t\r\n\f\v\u00a0\u3000\"'"
# 브라우저 개발자 도구 HAR(프록시 경유 아님)는 복호화(decrypted) 근거가 아니다
BROWSER_HAR_CREATORS: tuple[str, ...] = ("webinspector", "firefox", "chrome", "chromium", "edge", "safari", "brave", "opera")
AUTH_SCHEMES = ("bearer", "basic", "digest", "token", "apikey", "negotiate", "ntlm", "hoba", "oauth", "mutual")
WEAK_CIPHER_RX = re.compile(r"RC4|3DES|DES|NULL|EXPORT|MD5|anon", re.I)
COOKIE_NAME_RX = re.compile(r"(?i)(sess|sid|token|auth|jwt)")
LOGIN_PATH_RX = re.compile(r"(?i)(login|signin|sign-in|auth|token|session|oauth|account|profile|/me(?:/|$|\?))")
# 버전 확인 통신 (version_check 태그, CODE-04): 필드는 키 토큰 완전 일치(key_matches), 경로·응답 규칙은 checks/flow.py 와 같은 원문을 쓴다
VERSION_FIELD_RX = re.compile(VERSION_FIELD_PATTERN, re.I)
VERSION_RESPONSE_RX = re.compile(UPDATE_RESPONSE_PATTERN, re.I)
VERSION_PATH_RX = re.compile(VERSION_PATH_PATTERN)
CONFIG_PATH_RX = re.compile(CONFIG_PATH_PATTERN)
PII_JSON_KEY_RX = re.compile(r"(?i)^(name|first_?name|last_?name|full_?name|user_?name|phone|phone_?number|mobile|tel|email|e_mail|mail|"
                             r"address|addr|birth|birthday|birth_?date|dob|gender|sex|ssn|rrn|card_?no|card_?number|account_?no|"
                             r"이름|전화|전화번호|주소|생년월일|성별)$")
EXTRA_SENSITIVE_PATTERNS: list[dict[str, str]] = [
    {"regex": r"(?:(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+|[A-Za-z0-9._%+-]{1,64})@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "desc": "이메일"},
    {"regex": r"(?<![\d.])\+\d{9,14}(?![\d.])", "desc": "국제 전화번호"},
    {"regex": r"(?i)(idfa|idfv|advertising_?id|advertisingidentifier|gaid|adid|android_?id|ssaid)[\"']?\s*[:=]\s*[\"']?[0-9A-Fa-f-]{8,}",
     "desc": "광고·기기 식별자"},
]
FLOW_SENSITIVE_PATTERNS: list[dict[str, str]] = list(SENSITIVE_PATTERNS) + EXTRA_SENSITIVE_PATTERNS
# 키 없이 값만으로 알아보는 패턴: JWT, 주민등록번호, 카드번호, 휴대폰번호, 이메일, 국제 전화번호
_VALUE_PATTERNS = frozenset(p["regex"] for p in (*SENSITIVE_PATTERNS[3:], *EXTRA_SENSITIVE_PATTERNS[:2]))
MIN_PRINTABLE_RUN = 6
EXCERPT_LIMIT = 160
MAX_HITS = 30
MAX_BASE64_TOKENS = 400
MAX_JWT = 10
CLAIMS_TEXT_LIMIT = 512
MAX_JSON_DEPTH = 50                        # 키 이름을 모을 때 따라가는 중첩 배열 깊이
ERROR_MSG_LIMIT = 400                      # 저장 오류 문구 상한 (마스킹 후 자름)
ERROR_SCAN_LIMIT = 4096                    # 오류 문구 마스킹 입력 상한
_PRINTABLE_RUN_RX = re.compile(rb"(?:[\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){%d,}" % MIN_PRINTABLE_RUN)
_JSON_SCALAR_RX = re.compile(r'"(?P<key>(?:[^"\\]|\\.){1,64})"(?P<sep>\s*:\s*)(?P<val>"(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*|true|false|null)')
_FORM_PAIR_RX = re.compile(r"(?P<key>[^&=\s]{1,64})=(?P<val>[^&\s]*)")
_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


# off 모드의 판정 단계: 텍스트는 full 과 같게 가려 다음 단계에 넘기고 sensitive_hits 발췌만 원문으로 남긴다 (설정값 아님, 이 모듈 안에서만 사용)
_JUDGE = "judge"


def _judge_mode(mode: str) -> str:
    """판정용 사본을 만드는 마스킹 수준: off 는 _JUDGE, 나머지는 그대로."""
    return _JUDGE if mode == "off" else mode


def masked(length: int) -> str:
    return f"<masked:{max(0, int(length))}>"


def is_placeholder(value: str) -> bool:
    return PLACEHOLDER_RX.fullmatch(value.strip()) is not None


_FP_KEY = secrets.token_bytes(32)          # 프로세스 한정 키: 저장된 지문으로 짧은 비밀값을 역추정하지 못하게 한다
FP_KEY_ID = hashlib.sha256(b"auth_fp key id" + _FP_KEY).hexdigest()[:8]      # 지문과 함께 저장하는 키 식별자: 같은 키의 지문끼리만 '다름' 을 말할 수 있다


def fingerprint(value: str) -> str:
    """비밀값의 비가역 지문 (프로세스 한정 키 HMAC-SHA256 앞 12자): 로그아웃 이후 동일 토큰 재사용 판단용.

    키는 프로세스마다 새로 만들므로 재시작 전후의 지문은 서로 비교되지 않는다 (오탐 없이 미탐만 생긴다).
    """
    return hmac.new(_FP_KEY, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:12]


# ---------------------------------------------------------------------------- 헤더

def header_needs_mask(name: str) -> bool:
    low = name.strip().lower()
    return low in MASKED_HEADERS or sensitive_name(low) == "strong"


def mask_header_value(name: str, value: str) -> str:
    """스킴 유지·비밀값 <masked:N>. 이미 마스킹된 값(<masked:N>)은 그대로 둔다."""
    low = name.strip().lower()
    value = str(value)
    if low in ("authorization", "proxy-authorization"):
        head, sep, rest = value.partition(" ")
        if sep and head.lower() in AUTH_SCHEMES:
            rest = rest.strip()
            return value if is_placeholder(rest) else f"{head} {masked(len(rest))}"
        return value if is_placeholder(value) else masked(len(value))
    if low == "set-cookie":
        first, sep, attrs = value.partition(";")
        key, eq, cookie_value = first.partition("=")
        if eq:
            cookie_value = cookie_value.strip()
            masked_value = cookie_value if is_placeholder(cookie_value) else masked(len(cookie_value))
            return f"{key.strip()}={masked_value}{';' + attrs if sep else ''}"
        return value if is_placeholder(value) else masked(len(value))
    if low == "cookie":
        parts: list[str] = []
        for piece in value.split(";"):
            piece = piece.strip()
            if not piece:
                continue
            key, eq, cookie_value = piece.partition("=")
            if eq:
                cookie_value = cookie_value.strip()
                parts.append(f"{key.strip()}={cookie_value if is_placeholder(cookie_value) else masked(len(cookie_value))}")
            else:
                parts.append(piece if is_placeholder(piece) else masked(len(piece)))
        return "; ".join(parts)
    return value if is_placeholder(value) else masked(len(value))


def mask_headers(headers: Iterable[Iterable[Any]]) -> list[list[str]]:
    """[이름, 값] 목록 → 민감 헤더 값만 마스킹 (순서·중복 유지)."""
    out: list[list[str]] = []
    for pair in headers or []:
        try:
            name, value = pair[0], pair[1]
        except (TypeError, IndexError, KeyError):
            continue
        name, value = str(name), "" if value is None else str(value)
        out.append([name, mask_header_value(name, value) if header_needs_mask(name) else value])
    return out


def parse_cookie_attrs(set_cookie: str) -> dict[str, Any]:
    """Set-Cookie 값 → {name, secure, httponly, samesite(str|None)} (마스킹 전후 모두 해석 가능)."""
    first, _sep, attrs = str(set_cookie).partition(";")
    name = first.partition("=")[0].strip()
    info: dict[str, Any] = {"name": name, "secure": False, "httponly": False, "samesite": None}
    for attr in attrs.split(";"):
        key, _eq, val = attr.strip().partition("=")
        low = key.strip().lower()
        if low == "secure":
            info["secure"] = True
        elif low == "httponly":
            info["httponly"] = True
        elif low == "samesite":
            info["samesite"] = val.strip() or "unset"
    return info


# ---------------------------------------------------------------------------- 마커

def _encoded_pattern(marker: str) -> str:
    """마커를 원문 또는 퍼센트 인코딩(대소문자 무관 16진수, 공백은 + 또는 %20)으로 찾는 정규식."""
    parts: list[str] = []
    for ch in marker:
        if ch in _UNRESERVED:
            parts.append(re.escape(ch))
        elif ch == " ":
            parts.append(r"(?:\+|%20| )")
        else:
            encoded = "".join(f"%{b:02x}" for b in ch.encode("utf-8"))
            parts.append(f"(?:{re.escape(ch)}|{re.escape(encoded)})")
    return "".join(parts)


def _json_escaped_pattern(marker: str) -> str:
    """마커를 원문 또는 JSON 이스케이프(\\uXXXX, \\/)로 찾는 정규식."""
    parts: list[str] = []
    for ch in marker:
        alternatives = [re.escape(ch)]
        code = ord(ch)
        if code < 0x10000:
            alternatives.append(r"\\u" + f"{code:04x}")
        else:
            hi, lo = divmod(code - 0x10000, 0x400)
            alternatives.append(r"\\u" + f"{0xD800 + hi:04x}" + r"\\u" + f"{0xDC00 + lo:04x}")
        if ch == "/":
            alternatives.append(r"\\/")
        parts.append("(?:" + "|".join(alternatives) + ")")
    return "".join(parts)


@functools.lru_cache(maxsize=256)
def _marker_regexes(marker: str) -> tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    before, after = known.marker_edges(marker)
    return tuple(re.compile(before + form + after, re.I) for form in (re.escape(marker), _encoded_pattern(marker), _json_escaped_pattern(marker)))


known.on_change(_marker_regexes.cache_clear)


def _b64_decode_text(token: str) -> str | None:
    """base64/base64url 토큰 → 출력 가능 텍스트 (아니면 None)."""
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


def _decoded_b64_tokens(text: str) -> list[str]:
    """text 안의 base64/base64url 모양 토큰(16자 이상) 중 출력 가능 텍스트로 해석되는 것들 (최대 MAX_BASE64_TOKENS 개 검사)."""
    out: list[str] = []
    for n, m in enumerate(BASE64_TOKEN_RX.finditer(text)):
        if n >= MAX_BASE64_TOKENS:
            break
        decoded = _b64_decode_text(m.group(0))
        if decoded:
            out.append(decoded)
    return out


def _find_marker(text: str, marker: str, decoded_b64: list[str] | None = None) -> tuple[bool, str | None]:
    """마커 하나가 text 에 원문(None)·URL 인코딩·JSON 이스케이프·base64 로 들어 있는지 → (발견 여부, encoding)."""
    raw_rx, enc_rx, json_rx = _marker_regexes(marker)
    if raw_rx.search(text):
        return True, None
    if ("%" in text or "+" in text) and enc_rx.search(text):
        return True, "urlencoded"
    if "\\" in text and json_rx.search(text):
        return True, "json-escaped"
    tokens = decoded_b64 if decoded_b64 is not None else _decoded_b64_tokens(text)
    if any(raw_rx.search(d) or enc_rx.search(d) or ("\\" in d and json_rx.search(d)) for d in tokens):   # base64 안의 JSON 이스케이프 포함
        return True, "base64"
    return False, None


def _form_value_variants(value: str) -> list[str]:
    """폼 값의 URL 디코딩 변형 (unquote_plus·unquote, 원문과 다른 것만): 퍼센트 인코딩된 base64(%2B·%2F·%3D) 안의 마커 판정용."""
    out: list[str] = []
    for variant in (unquote_plus(value), unquote(value)):
        if variant != value and variant not in out:
            out.append(variant)
    return out


def match_markers(text: str, markers: Iterable[str], *, content_type: str = "") -> list[tuple[int, str | None]]:
    """마커 k(1부터)가 원문(None)·URL 인코딩(urlencoded)·JSON 이스케이프(json-escaped)·base64 로 들어 있는지 → [(k, encoding)].

    폼 모양 텍스트는 값마다 URL 디코딩한 뒤 다시 비교한다 (퍼센트 인코딩된 base64 값 안의 마커 → base64)."""
    hits: list[tuple[int, str | None]] = []
    marker_list = [str(m) for m in markers if str(m).strip()]
    if not text or not marker_list:
        return hits
    decoded_b64 = _decoded_b64_tokens(text)
    form_values: list[str] | None = None
    for k, marker in enumerate(marker_list, 1):
        found, encoding = _find_marker(text, marker, decoded_b64)
        if found:
            hits.append((k, encoding))
            continue
        if form_values is None:
            form_values = []
            if ("%" in text or "+" in text) and _looks_like_form(text, content_type):
                for m in _FORM_PAIR_RX.finditer(text):
                    form_values.extend(_form_value_variants(m.group("val")))
        for value in form_values:
            found, encoding = _find_marker(value, marker)
            if found:
                hits.append((k, "urlencoded" if encoding is None else encoding))
                break
    return hits


def marker_set_id(markers: Iterable[str]) -> str | None:
    """수집 때 대조한 마커 목록의 식별자 '<개수>:<해시 앞 16비트>' (flow.extra.marker_set). flow.sensitive 가 지금 설정과 같은 목록으로 이미 대조한
    플로우인지 구분한다. 전화번호 같은 짧은 값을 저장된 해시로 역추정하지 못하도록 16비트만 남긴다. 마커가 없으면 None."""
    values = sorted({str(m).strip().lower() for m in markers if str(m).strip()})
    return f"{len(values)}:{hashlib.sha256(chr(10).join(values).encode('utf-8', 'replace')).hexdigest()[:4]}" if values else None


def rescan_markers(flow: Any, markers: Iterable[str], *, request_text: str = "", response_text: str | None = None) -> tuple[list[tuple[str, str]], bool]:
    """저장된 플로우를 수집 때와 같은 규칙으로 다시 대조 → ([(위치, 마커 라벨)], 요청 쪽 저장값이 모두 원문인지).

    본문은 호출자가 전체 텍스트로 넘긴다. URL 은 userinfo·경로·쿼리·프래그먼트만 보고 호스트 이름(Host 헤더 포함)은 보지 않는다. 가려진 값
    (<masked:N>)은 대조할 수 없으므로 두 번째 값이 False 다. 단, JWT 가 아닌 Bearer 토큰은 입력값을 담지 않는 난수로 보고 제외한다."""
    marker_list = [str(m) for m in markers if str(m).strip()]
    request, response = (getattr(flow, side, None) or {} for side in ("request", "response"))
    found: list[tuple[str, str]] = []
    texts: list[tuple[str, str, str]] = []                    # (위치, 텍스트, Content-Type)
    url = str(request.get("url") or request.get("path") or "")
    raw = "<masked:" not in url
    try:
        found += [("URL", label) for label in mask_url(url, marker_list, [], query=request.get("query") or None, mode="off")[1]["markers"]]
    except ValueError:
        raw = False
    token_jwt = any(str(j.get("where")) == "authorization" for j in getattr(flow, "jwt", None) or [])
    for side, message in (("요청", request), ("응답", response if response_text is not None else {})):
        for name, value in message.get("headers") or []:
            low = str(name).strip().lower()
            if low in ("host", ":authority", "authority"):
                continue
            opaque = low == "authorization" and str(value).lower().startswith("bearer <masked:") and not token_jwt
            raw = raw and (side == "응답" or opaque or "<masked:" not in str(value))
            found += [(f"{side} 헤더 {name}", label) for label in _credential_markers(str(name), str(value), marker_list)]
    raw = raw and "<masked:" not in request_text
    texts.append(("요청 본문", request_text, str((request.get("body") or {}).get("content_type") or "")))
    if response_text is not None:
        texts.append(("응답 본문", response_text, str((response.get("body") or {}).get("content_type") or "")))
    for sample in (getattr(flow, "websocket", None) or {}).get("samples") or []:
        if sample.get("from_client") or response_text is not None:
            raw = raw and not (sample.get("from_client") and "<masked:" in str(sample.get("text") or ""))
            texts.append(("WebSocket 메시지", str(sample.get("text") or ""), ""))
    for where, text, content_type in texts:
        found += [(where, marker_label(k, encoding)) for k, encoding in match_markers(text, marker_list, content_type=content_type)]
    return list(dict.fromkeys(found)), raw


def marker_label(k: int, encoding: str | None) -> str:
    return f"marker:{k}" if encoding is None else f"marker:{k} ({encoding})"


def mask_jwts(text: str, mode: str = "full", markers: Iterable[str] = (), *, marker_only: bool = False) -> tuple[str, int, list[str]]:
    """JWT(JWS·JWE) 토큰 마스킹 → (텍스트, 처리 토큰 수, 마커 라벨).

    헤더(JWS 는 클레임까지)가 JSON 객체로 해석되는 토큰만 JWT 로 본다 (아니면 다른 규칙에 맡긴다). 헤더·클레임에 입력 마커가 있으면
    토큰 전체를 <marker:k> 로, 아니면 full 은 토큰 전체 <masked:N>, partial 은 헤더·클레임을 길이 비례 마스킹하고 서명을 <masked:N> 으로
    바꾼다 (서명 없는 토큰은 서명 자리 없음). 애드온 partial 모드의 '헤더.클레임.<masked:N>' 도 같은 규칙을 따른다. 서명 원문은 어느
    모드에서도 남지 않는다. marker_only 이면 마커가 든 토큰만 바꾸고 나머지는 그대로 둔다 (마커 치환 단계용). off 는 원문을 돌려주고
    토큰 수와 마커 라벨만 full 과 같게 센다.
    """
    if not text or "eyJ" not in text:
        return text, 0, []
    if mode == "off":
        return (text, *mask_jwts(text, _JUDGE, markers, marker_only=marker_only)[1:])
    marker_list = [str(m) for m in markers if str(m).strip()]
    labels: list[str] = []
    count = 0

    def marker_index(decoded: str) -> int | None:
        if not marker_list:
            return None
        found = match_markers(decoded, marker_list)
        for k, _encoding in found:
            label = marker_label(k, "base64")
            if label not in labels:
                labels.append(label)
        return found[0][0] if found else None

    def jwe_repl(m: re.Match[str]) -> str:
        nonlocal count
        token = m.group(0)
        header = _b64url_json(token.split(".", 1)[0])
        if header is None or "enc" not in header:
            return token
        k = marker_index(json.dumps(header, ensure_ascii=False))
        if k:
            count += 1
            return f"<marker:{k}>"
        if marker_only:
            return token
        count += 1
        return masked(len(token))

    def jws_repl(m: re.Match[str]) -> str:
        nonlocal count
        token = m.group(0)
        head, _dot, rest = token.partition(".")
        claims = rest.split(".", 1)[0]
        header, payload = _b64url_json(head), _b64url_json(claims)
        if header is None or payload is None:
            return token
        k = marker_index(json.dumps(header, ensure_ascii=False) + "\n" + json.dumps(payload, ensure_ascii=False))
        if k:
            count += 1
            return f"<marker:{k}>"
        if marker_only:
            return token
        count += 1
        sig_masked, sig = m.group("sig_masked"), m.group("sig")
        if mode != "partial":
            if sig_masked is not None:
                return masked(len(token) - len(f"<masked:{sig_masked}>") + int(sig_masked))
            return masked(len(token))
        base = mask_value(f"{head}.{claims}")
        if sig_masked is not None:
            return f"{base}.{masked(int(sig_masked))}"
        if sig:
            return f"{base}.{masked(len(sig))}"
        return base + ("." if sig is not None else "")

    text = _JWE_RX.sub(jwe_repl, text)
    text = _JWS_RX.sub(jws_repl, text)
    return text, count, labels


def mask_markers(text: str, markers: Iterable[str], *, content_type: str = "") -> tuple[str, list[str]]:
    """마커를 모든 인코딩 변형에서 <marker:k> 로 치환 → (치환 텍스트, ['marker:k', 'marker:k (urlencoded)', ...]).

    마커가 든 JWT 는 토큰 전체를 먼저 <marker:k> 로 바꾸고(클레임만 바꾸면 서명이 남는다), 폼 값은 URL 디코딩 후 다시 비교한다."""
    marker_list = [str(m) for m in markers if str(m).strip()]
    if not text or not marker_list:
        return text, []
    labels: list[str] = []
    if "eyJ" in text:
        text, _count, jwt_labels = mask_jwts(text, markers=marker_list, marker_only=True)
        labels.extend(jwt_labels)
    if ("%" in text or "+" in text) and _looks_like_form(text, content_type):
        # 폼 값은 URL 디코딩 후 판정해 값 전체를 바꾼다 (퍼센트 인코딩된 base64 를 토큰 단위로 바꾸면 '%2B…' 꼬리가 남는다)
        def _form_repl(m: re.Match[str]) -> str:
            value = m.group("val")
            if not value or PLACEHOLDER_RX.search(value) or ("%" not in value and "+" not in value):
                return m.group(0)
            for variant in _form_value_variants(value):
                for k, marker in enumerate(marker_list, 1):
                    found, encoding = _find_marker(variant, marker)
                    if found:
                        labels.append(marker_label(k, "urlencoded" if encoding is None else encoding))
                        return f"{m.group('key')}=<marker:{k}>"
            return m.group(0)

        text = _FORM_PAIR_RX.sub(_form_repl, text)
    for k, marker in enumerate(marker_list, 1):
        raw_rx, enc_rx, json_rx = _marker_regexes(marker)
        placeholder = f"<marker:{k}>"
        text, n = raw_rx.subn(placeholder, text)
        if n:
            labels.append(marker_label(k, None))
        if "%" in text or "+" in text:
            text, n = enc_rx.subn(placeholder, text)
            if n:
                labels.append(marker_label(k, "urlencoded"))
        if "\\" in text:
            text, n = json_rx.subn(placeholder, text)
            if n:
                labels.append(marker_label(k, "json-escaped"))

        def _b64_repl(m: re.Match[str], _raw_rx: re.Pattern[str] = raw_rx, _enc_rx: re.Pattern[str] = enc_rx,
                      _json_rx: re.Pattern[str] = json_rx, _ph: str = placeholder) -> str:
            decoded = _b64_decode_text(m.group(0))
            if decoded and (_raw_rx.search(decoded) or _enc_rx.search(decoded) or ("\\" in decoded and _json_rx.search(decoded))):
                return _ph
            return m.group(0)

        before = text.count(placeholder)
        text = BASE64_TOKEN_RX.sub(_b64_repl, text, count=MAX_BASE64_TOKENS)
        if text.count(placeholder) > before:
            labels.append(marker_label(k, "base64"))
    return text, _dedupe(labels)


def _dedupe(items: Iterable[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


# ---------------------------------------------------------------------------- 민감 패턴·키 마스킹

@functools.lru_cache(maxsize=64)
def _compile_patterns(spec: tuple[tuple[str, str], ...]) -> tuple[tuple[re.Pattern[str], str], ...]:
    return tuple((re.compile(rx), desc) for rx, desc in spec)


# 기본 패턴별 필수 문자열(소문자): 텍스트에 하나도 없으면 그 패턴은 건너뛴다 (큰 본문에서 대소문자 무시 대안 정규식 비용 절감)
_PREFILTER_KEYWORDS: dict[str, tuple[str, ...]] = {
    SENSITIVE_PATTERNS[0]["regex"]: ("password", "passwd", "pwd", "passphrase", "비밀번호"),
    SENSITIVE_PATTERNS[1]["regex"]: ("token", "api", "secret", "authorization"),
    SENSITIVE_PATTERNS[2]["regex"]: ("bearer",),
    SENSITIVE_PATTERNS[3]["regex"]: ("eyj",),
    EXTRA_SENSITIVE_PATTERNS[0]["regex"]: ("@",),
    EXTRA_SENSITIVE_PATTERNS[1]["regex"]: ("+",),
    EXTRA_SENSITIVE_PATTERNS[2]["regex"]: ("idfa", "idfv", "advertising", "gaid", "adid", "android", "ssaid"),
}


def _active_patterns(compiled: tuple[tuple[re.Pattern[str], str], ...], text: str) -> tuple[tuple[re.Pattern[str], str], ...]:
    """텍스트에 필수 문자열이 있는 패턴만 (사용자 정의 패턴은 항상 포함)."""
    low = text.lower()
    out = []
    for rx, desc in compiled:
        keys = _PREFILTER_KEYWORDS.get(rx.pattern)
        if keys is None or any(k in low for k in keys):
            out.append((rx, desc))
    return tuple(out)


def _pattern_spec(patterns: Iterable[dict[str, str]] | None) -> tuple[tuple[str, str], ...]:
    source = list(patterns) if patterns is not None else FLOW_SENSITIVE_PATTERNS
    return tuple((str(p["regex"]), str(p.get("desc") or "민감 패턴")) for p in source if isinstance(p, dict) and p.get("regex"))


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for s, e in sorted(spans):
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def _only_key(chunk: str) -> bool:
    """'키 + 구분자 (+ 여는 괄호, 인증 스킴)' 뿐이면 True: 뒤따르는 자리표시자가 값이므로 이미 마스킹된 구간이다 (예: password=<masked:7>).
    공백을 받는 반복이 이어진 정규식은 긴 공백에서 세제곱 시간이 걸리므로 앞에서부터 한 번만 훑는다."""
    rest = chunk.lstrip(_BLANKS_AND_QUOTES + "{,")
    rest = rest[_KEY_WORD_RX.match(rest).end():].lstrip(_BLANKS_AND_QUOTES)
    rest = (rest[1:] if rest.startswith((":", "=")) else rest).strip(_BLANKS_AND_QUOTES + "}[],")
    return not rest or _SCHEME_WORD_RX.fullmatch(rest + " ") is not None


def _mask_span(span: str, compiled: tuple[tuple[re.Pattern[str], str], ...] = ()) -> str:
    """민감 패턴 일치 구간 마스킹. 자리표시자(<masked:N>, <marker:k>)가 섞인 구간은 자리표시자를 유지하고, 자리표시자 앞의 '키 + 구분자'
    는 그대로 두며, 나머지 조각은 패턴을 다시 적용해 일치한 부분만 가린다 (탐욕적 일치가 뒤따르는 일반 필드까지 가리지 않게)."""
    if not PLACEHOLDER_RX.search(span):
        return mask_match(span)
    pieces: list[str] = []
    pos = 0
    first = True
    for m in PLACEHOLDER_RX.finditer(span):
        chunk = span[pos:m.start()]
        if first and _only_key(chunk):
            pieces.append(chunk)
        else:
            pieces.append(_mask_matches(chunk, compiled))
        pieces.append(m.group(0))
        pos = m.end()
        first = False
    pieces.append(_mask_matches(span[pos:], compiled))
    return "".join(pieces)


def _mask_matches(text: str, compiled: tuple[tuple[re.Pattern[str], str], ...]) -> str:
    """text 안의 패턴 일치 구간만 가린다 (자리표시자 없는 조각용)."""
    if not text.strip() or not compiled:
        return text
    spans = [(m.start(), m.end()) for rx, _desc in compiled for m in rx.finditer(text) if m.end() > m.start()]
    if not spans:
        return text
    pieces: list[str] = []
    pos = 0
    for s, e in _merge_spans(spans):
        pieces.append(text[pos:s])
        pieces.append(mask_match(text[s:e]))
        pos = e
    pieces.append(text[pos:])
    return "".join(pieces)


def _raw_lines(text: str, raw: str) -> list[str]:
    """가린 사본 text 의 줄마다 발췌로 쓸 원문 줄. 줄바꿈이 든 값이 자리표시자 하나로 줄면 줄 수가 어긋나므로 첫 자리표시자 앞 글자가 같은
    줄로 맞춘다. 사본의 줄이 더 많으면(퍼센트 인코딩을 푼 경로) 원문 전체를 쓴다."""
    lines, source = text.splitlines(), raw.splitlines()
    extra = len(source) - len(lines)
    if extra <= 0:
        return source if not extra else [raw] * len(lines)
    starts: list[int] = []
    shift = 0
    for i, line in enumerate(lines):
        head = PLACEHOLDER_RX.split(line, maxsplit=1)[0].rstrip('"')
        while shift < extra and not source[i + shift].startswith(head):
            shift += 1
        starts.append(i + shift)
    return [" ".join(source[s:e]) for s, e in zip(starts, starts[1:] + [len(source)])]


def mask_sensitive(text: str, patterns: Iterable[dict[str, str]] | None = None, *, location: str = "",
                   max_hits: int = MAX_HITS, mode: str = "full", raw: str | None = None) -> tuple[str, list[str]]:
    """민감 패턴 일치 구간을 mask_match 로 가린다 → (마스킹 텍스트, ['[desc, …] 위치: 발췌', ...]). 줄 단위(adb.scan_sensitive 와 같은 규칙)이며
    한 줄(한 줄짜리 JSON 등)에서 일치한 패턴 이름을 모두 남긴다. JWT 는 일반 패턴보다 먼저 mask_jwts(mode) 로 토큰 전체(서명 포함)를
    가리고 'JWT' 로 기록한다 (일반 JWT 패턴은 헤더.클레임만 덮어 서명이 남는다). off 는 원문 텍스트와 원문 발췌를 돌려준다. raw 는 판정
    단계(_JUDGE)의 발췌에 쓸 원문이다 (text 는 앞 단계가 가린 사본)."""
    if not text:
        return text, []
    if mode == "off":
        return text, mask_sensitive(text, patterns, location=location, max_hits=max_hits, mode=_JUDGE)[1]
    compiled = _active_patterns(_compile_patterns(_pattern_spec(patterns)), text)
    jwt_possible = "eyJ" in text
    if not compiled and not jwt_possible:
        return text, []
    hits: list[str] = []
    out_lines: list[str] = []
    raw_lines: list[str] = []
    for index, line in enumerate(text.splitlines(keepends=True)):
        spans: list[tuple[int, int]] = []
        labels: list[str] = []
        if jwt_possible and "eyJ" in line:
            line, jwt_count, _jwt_labels = mask_jwts(line, mode)
            if jwt_count:
                labels.append("JWT")
        for rx, desc in compiled:
            for m in rx.finditer(line):
                if m.end() > m.start() and not PLACEHOLDER_RX.fullmatch(m.group(0)):
                    spans.append((m.start(), m.end()))
                    if desc not in labels:
                        labels.append(desc)
        label = ", ".join(labels)
        if not spans and not labels:
            out_lines.append(line)
            continue
        pieces: list[str] = []
        pos = 0
        for s, e in _merge_spans(spans):
            pieces.append(line[pos:s])
            pieces.append(_mask_span(line[s:e], compiled))
            pos = e
        pieces.append(line[pos:])
        masked_line = "".join(pieces)
        out_lines.append(masked_line)
        if len(hits) < max_hits:
            if mode == _JUDGE:
                raw_lines = raw_lines or _raw_lines(text, text if raw is None else raw)
                masked_line = raw_lines[index]
            excerpt = masked_line.strip()[:EXCERPT_LIMIT]
            hits.append(f"[{label}] {location}: {excerpt}" if location else f"[{label}] {excerpt}")
    return "".join(out_lines), hits


def _looks_like_form(text: str, content_type: str) -> bool:
    if "x-www-form-urlencoded" in content_type.lower():
        return True
    sample = text[:512]
    return "=" in sample and "{" not in sample and " " not in sample.strip() and "\n" not in sample.strip()


def mask_json_keys(text: str, content_type: str = "", patterns: Iterable[dict[str, str]] | None = None, labels: list[str] | None = None) -> str:
    """SENSITIVE_JSON_KEY_RX / TOKEN_PARAM_RX 키의 JSON 스칼라·배열 값과 폼 값을 <masked:N> 으로 바꾼다 (키는 유지). 배열 원소가 patterns 의
    개인정보·JWT 값이면 그 이름을 labels 에 더한다: 가린 뒤에는 mask_sensitive 가 알아볼 수 없어 flow.sensitive 의 근거가 사라진다."""
    if not text:
        return text

    def _json_repl(m: re.Match[str]) -> str:
        key, val = m.group("key"), m.group("val")
        if not SENSITIVE_JSON_KEY_RX.search(key) and not TOKEN_PARAM_RX.match(key):
            return m.group(0)
        inner = val[1:-1] if val.startswith('"') else val
        if val in ("null", "true", "false") or is_placeholder(inner):
            return m.group(0)
        return f'"{key}"{m.group("sep")}"{masked(len(inner))}"'

    def _list_value(value: str) -> str:
        if is_placeholder(value):
            return value
        if labels is not None:
            desc = "JWT" if _is_jwt_text(value) else next((d for rx, d in value_patterns if rx.fullmatch(value)), None)
            if desc and desc not in labels:
                labels.append(desc)
        return masked(len(value))

    if "{" in text or "[" in text:
        value_patterns = [(rx, desc) for rx, desc in _compile_patterns(_pattern_spec(patterns)) if rx.pattern in _VALUE_PATTERNS]
        text = _JSON_SCALAR_RX.sub(_json_repl, text)
        text = mask_json_lists(text, lambda key: SENSITIVE_JSON_KEY_RX.search(key) or TOKEN_PARAM_RX.match(key), _list_value)
    if _looks_like_form(text, content_type):
        def _form_repl(m: re.Match[str]) -> str:
            key, val = m.group("key"), m.group("val")
            if (SENSITIVE_JSON_KEY_RX.search(key) or TOKEN_PARAM_RX.match(key)) and val and not is_placeholder(val):
                return f"{key}={masked(len(val))}"
            return m.group(0)
        text = _FORM_PAIR_RX.sub(_form_repl, text)
    return text


def mask_body_text(text: str, *, content_type: str = "", markers: Iterable[str] = (), patterns: Iterable[dict[str, str]] | None = None,
                   location: str = "본문", mode: str = "full") -> tuple[str, list[str], list[str]]:
    """본문 텍스트 마스킹 파이프라인: 마커(마커가 든 JWT 전체 포함) → JSON/폼 키 → JWT·민감 패턴 → (마스킹 텍스트, sensitive_hits,
    marker 라벨). mode 는 JWT 마스킹 수준(full|partial) 또는 off(텍스트·발췌 원문, 적중·라벨은 full 과 같음)이다."""
    if mode == "off":
        return (text, *mask_body_text(text, content_type=content_type, markers=markers, patterns=patterns, location=location, mode=_JUDGE)[1:])
    raw = text
    text, marker_hits = mask_markers(text, markers, content_type=content_type)
    list_labels: list[str] = []
    text = mask_json_keys(text, content_type, patterns, list_labels)
    text, sensitive_hits = mask_sensitive(text, patterns, location=location, mode=mode, raw=raw)
    if list_labels:
        shown = raw if mode == _JUDGE else text
        sensitive_hits.insert(0, f"[{', '.join(list_labels)}] {location}: {' '.join(shown.split())[:EXCERPT_LIMIT]}")
    return text, sensitive_hits, marker_hits


# ---------------------------------------------------------------------------- URL

def _quote_keep_placeholders(value: str) -> str:
    pieces: list[str] = []
    pos = 0
    for m in PLACEHOLDER_RX.finditer(value):
        pieces.append(quote(value[pos:m.start()], safe="*"))      # mask_match 의 '*' 는 읽기 쉽게 그대로 둔다
        pieces.append(m.group(0))
        pos = m.end()
    pieces.append(quote(value[pos:], safe="*"))
    return "".join(pieces)


def encode_query(pairs: Iterable[Iterable[str]]) -> str:
    return "&".join(f"{quote(str(k), safe='')}={_quote_keep_placeholders(str(v))}" if v is not None and str(v) != "" else quote(str(k), safe="")
                    for k, v in pairs)


def _text_pairs(pairs: Iterable[Iterable[Any]]) -> list[list[str]]:
    """(키, 값) 목록 → 문자열 쌍 목록 (형식이 어긋난 원소는 버리고 None 값은 빈 문자열)."""
    out: list[list[str]] = []
    for pair in pairs or []:
        try:
            out.append([str(pair[0]), "" if pair[1] is None else str(pair[1])])
        except (TypeError, IndexError, KeyError):
            continue
    return out


def mask_query_pairs(pairs: Iterable[Iterable[Any]], markers: Iterable[str] = (), patterns: Iterable[dict[str, str]] | None = None,
                     *, mode: str = "full", location: str = "URL 쿼리") -> tuple[list[list[str]], list[str], list[str], list[str]]:
    """쿼리 (키, 값) 목록 → (마스킹 목록, 토큰 키 목록, marker 라벨, sensitive_hits).

    토큰 키(TOKEN_PARAM_RX)·JWT 값은 <masked:N> 이며, 그 값에 입력 마커가 있으면 마스킹 전에 판정해 <marker:k> 로 남긴다 (값은 저장하지
    않고 마커 전송 사실만 남김). off 는 목록의 값을 원문으로 두고 나머지 결과는 full 과 같다."""
    if mode == "off":
        raw_pairs = _text_pairs(pairs)
        return (raw_pairs, *mask_query_pairs(raw_pairs, markers, patterns, mode=_JUDGE, location=location)[1:])
    marker_list = [str(m) for m in markers if str(m).strip()]
    out: list[list[str]] = []
    token_keys: list[str] = []
    marker_hits: list[str] = []
    sensitive_hits: list[str] = []
    for key, raw in _text_pairs(pairs):
        value = raw
        if TOKEN_PARAM_RX.match(key) or JWT_RX.fullmatch(value):
            if key not in token_keys:
                token_keys.append(key)
            found = match_markers(value, marker_list) if value and marker_list and not is_placeholder(value) else []
            if found:
                marker_hits.extend(marker_label(k, encoding) for k, encoding in found)
                out.append([key, f"<marker:{found[0][0]}>"])
            else:
                out.append([key, value if is_placeholder(value) else masked(len(value))])
            continue
        value, mh = mask_markers(value, marker_list)
        marker_hits.extend(mh)
        value, sh = mask_sensitive(value, patterns, location=location, mode=mode, raw=raw)
        sensitive_hits.extend(sh)
        out.append([key, value])
    return out, token_keys, _dedupe(marker_hits), sensitive_hits


def _is_jwt_text(value: str) -> bool:
    """value 전체가 JWT(JWS·JWE, 애드온 partial 형태 포함)인지: 헤더(·클레임)가 JSON 객체로 해석될 때만 참."""
    _masked_text, count, _labels = mask_jwts(value)
    return count > 0 and (_JWS_RX.fullmatch(value) is not None or _JWE_RX.fullmatch(value) is not None)


def mask_path(path: str) -> str:
    """JWT 경로 구간(퍼센트 인코딩 해제 후 판정)과 20자 이상 base64url 경로 구간 → <masked:N>."""
    if not path:
        return path
    out: list[str] = []
    for seg in path.split("/"):
        if not seg or is_placeholder(seg):
            out.append(seg)
            continue
        decoded = unquote(seg) if "%" in seg else seg
        if "eyJ" in decoded and _is_jwt_text(decoded):
            out.append(masked(len(seg)))
        elif LONG_PATH_SEGMENT_RX.match(seg):
            out.append(masked(len(seg)))
        else:
            out.append(seg)
    return "/".join(out)


def _split_observed_url(url: str) -> SplitResult:
    """관찰한 요청 URL 분해. Host 헤더가 잘못돼(괄호 불일치 등) urlsplit 이 거부하는 URL 도 형식 검사 없이 나눈다 → 플로우를 버리지 않고 판정."""
    try:
        return urlsplit(url)
    except ValueError:
        rest, _hash, fragment = url.partition("#")
        rest, _mark, query = rest.partition("?")
        scheme, _sep, rest = rest.rpartition("://")
        netloc, slash, path = rest.partition("/")
        return SplitResult(scheme.lower(), netloc, slash + path, query, fragment)


def mask_url(url: str, markers: Iterable[str] = (), patterns: Iterable[dict[str, str]] | None = None,
             query: Iterable[Iterable[Any]] | None = None, *, mode: str = "full", location: str = "URL",
             parts: SplitResult | None = None) -> tuple[str, dict[str, Any]]:
    """URL 마스킹 → (마스킹 URL, {"path", "query", "token_params", "markers", "sensitive_hits", "masked_url", "masked_path", "masked_query"}).
    query 를 주면 URL 대신 그 목록을 쓴다. off 는 URL·path·query 와 발췌가 원문이고 masked_* 는 어느 모드에서나 가린 값이다 (태그·id 판정용).

    userinfo(user:pass@host)는 통째로 가리고(입력 마커가 있으면 <marker:k>) token_params 에 'userinfo' 로 남긴다. 경로는 마커·JWT·민감
    패턴·긴 base64url 구간을 가린다. 프래그먼트는 key=value 모양이면 쿼리와 같은 규칙(토큰 키 포함), 아니면 마커·민감 패턴으로 가린다.
    해석할 수 없는 URL 은 ValueError (urlsplit). parts 는 이미 분해한 URL.
    """
    marker_list = [str(m) for m in markers if str(m).strip()]
    level = _judge_mode(mode)
    parts = parts or urlsplit(str(url))
    pairs = _text_pairs(query if query is not None else parse_qsl(parts.query, keep_blank_values=True))
    masked_pairs, token_keys, marker_hits, sensitive_hits = mask_query_pairs(pairs, marker_list, patterns, mode=level,
                                                                             location=f"{location} 쿼리")
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _at, hostport = netloc.rpartition("@")
        if userinfo and not is_placeholder(userinfo):
            found = match_markers(userinfo, marker_list) if marker_list else []
            if found:
                marker_hits = _dedupe(list(marker_hits) + [marker_label(k, encoding) for k, encoding in found])
                netloc = f"<marker:{found[0][0]}>@{hostport}"
            else:
                netloc = f"{masked(len(userinfo))}@{hostport}"
            if "userinfo" not in token_keys:
                token_keys.append("userinfo")
    raw_path = parts.path
    path_markers: list[str] = []
    if raw_path:
        decoded_path = unquote(raw_path) if "%" in raw_path else raw_path
        marked, path_markers = mask_markers(decoded_path, marker_list)
        if path_markers:
            raw_path = marked
        raw_path, path_hits = mask_sensitive(raw_path, patterns, location=f"{location} 경로", mode=level, raw=parts.path)
        sensitive_hits = list(path_hits) + list(sensitive_hits)
    fragment = parts.fragment
    if fragment:
        decoded_fragment = unquote(fragment) if "%" in fragment else fragment
        if "=" in fragment:
            frag_pairs, frag_keys, frag_markers, frag_hits = mask_query_pairs(parse_qsl(fragment, keep_blank_values=True), marker_list, patterns,
                                                                              mode=level, location=f"{location} 프래그먼트")
            token_keys += [k for k in frag_keys if k not in token_keys]
            marker_hits = _dedupe(list(marker_hits) + frag_markers)
            sensitive_hits = list(sensitive_hits) + frag_hits
            fragment = encode_query(frag_pairs)
        else:
            marked, frag_markers = mask_markers(decoded_fragment, marker_list)
            if frag_markers:
                fragment = marked
                marker_hits = _dedupe(list(marker_hits) + frag_markers)
            fragment, frag_hits = mask_sensitive(fragment, patterns, location=f"{location} 프래그먼트", mode=level, raw=parts.fragment)
            sensitive_hits = list(sensitive_hits) + frag_hits
    marker_hits = _dedupe(list(path_markers) + list(marker_hits))
    path = mask_path(raw_path)
    masked_query = encode_query(masked_pairs)
    masked_url = urlunsplit((parts.scheme, netloc, path, masked_query, fragment))
    full_path = path + (f"?{masked_query}" if masked_query else "")
    info = {"path": full_path, "query": masked_pairs, "token_params": token_keys, "markers": marker_hits, "sensitive_hits": sensitive_hits,
            "masked_url": masked_url, "masked_path": full_path, "masked_query": masked_pairs}
    if mode != "off":
        return masked_url, info
    raw_query = parts.query or encode_query(pairs)
    info.update({"path": parts.path + (f"?{raw_query}" if raw_query else ""), "query": pairs})
    raw_url = str(url) if parts.query or not raw_query else urlunsplit(parts._replace(query=raw_query))
    return raw_url.translate({9: None, 10: None, 13: None}), info          # urlsplit 처럼 탭·줄바꿈만 제거


def mask_urls_in_text(text: str, markers: Iterable[str] = (), patterns: Iterable[dict[str, str]] | None = None, *, mode: str = "full",
                      whole: bool = False, location: str = "URL") -> tuple[str, dict[str, Any]]:
    """텍스트 안의 절대 URL(scheme://…)마다 mask_url 적용 → (텍스트, {"token_params", "markers", "sensitive_hits"}).

    whole 이면(Location·Referer 처럼 값 자체가 URL 인 헤더) 절대 URL 이 없을 때 값 전체를 상대 참조(/path?query)로 보고 가린다.
    해석할 수 없는 URL 은 통째로 <masked:N>. off 는 텍스트를 원문으로 돌려준다."""
    if mode == "off":
        return text, mask_urls_in_text(text, markers, patterns, mode=_JUDGE, whole=whole, location=location)[1]
    info: dict[str, Any] = {"token_params": [], "markers": [], "sensitive_hits": []}
    if not text:
        return text, info

    def absorb(part: dict[str, Any]) -> None:
        info["token_params"] += [k for k in part["token_params"] if k not in info["token_params"]]
        info["markers"] = _dedupe(info["markers"] + list(part["markers"]))
        info["sensitive_hits"] += list(part["sensitive_hits"])

    def one(url: str) -> str:
        try:
            masked_url, part = mask_url(url, markers, patterns, mode=mode, location=location)
        except ValueError:
            return masked(len(url))
        absorb(part)
        return masked_url

    if "://" in text:
        replaced = _URL_IN_TEXT_RX.sub(lambda m: one(m.group(0)), text)
        if replaced != text or _URL_IN_TEXT_RX.search(text):
            return replaced, info
    stripped = text.strip()
    if whole and stripped and not is_placeholder(stripped) and (stripped.startswith(("/", "?")) or "?" in stripped or "#" in stripped):
        return one(stripped), info
    return text, info


# ---------------------------------------------------------------------------- JWT

def _b64url_json(segment: str) -> dict[str, Any] | None:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        value = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        try:
            return float(value) if isinstance(value, str) and value.strip().replace(".", "", 1).isdigit() else None
        except ValueError:
            return None
    return float(value)


def _is_pii_claim(key: str) -> bool:
    return key.strip().lower() in OIDC_PII_CLAIMS or PII_JSON_KEY_RX.match(key.strip()) is not None


def _mask_pii_claims(node: Any, markers: list[str], depth: int = 0) -> Any:
    """클레임 사전에서 개인정보 클레임(OIDC 표준 name·email·birthdate·address 등, PII_JSON_KEY_RX 키) 값을 통째로 가린다 (재귀).

    값에 입력 마커가 있으면 <marker:k>(어느 마커가 실렸는지 증적), 아니면 <masked:N>. 불리언·null·빈 문자열은 그대로 둔다."""
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for key, value in node.items():
            name = str(key)
            if _is_pii_claim(name) and value is not None and value != "" and not isinstance(value, bool):
                text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":"))
                if is_placeholder(text):
                    out[name] = text
                    continue
                found = match_markers(text, markers) if markers else []
                out[name] = f"<marker:{found[0][0]}>" if found else masked(len(text))
            elif depth < 8:
                out[name] = _mask_pii_claims(value, markers, depth + 1)
            else:
                out[name] = value
        return out
    if isinstance(node, list) and depth < 8:
        return [_mask_pii_claims(item, markers, depth + 1) for item in node]
    return node


def extract_jwt_info(text: str, where: str, *, mode: str = "full", markers: Iterable[str] = (), now: float | None = None,
                     patterns: Iterable[dict[str, str]] | None = None) -> list[dict[str, Any]]:
    """원문에서 JWT(eyJ…)를 찾아 {where, alg, typ, exp, iat, nbf, aud, age_hours, kid, claims_text, fp}. 값 자체는 담지 않는다.

    partial 모드의 claims_text 는 iss·sub 와 개인정보 클레임(_mask_pii_claims) 값을 가린 뒤 마커·민감 패턴 마스킹을 거친다. off 모드의
    claims_text 는 클레임 원문이다 (UTF-8 로 쓸 수 없는 고립 서로게이트만 ? 로 바꿈)."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    if not text:
        return out
    for m in JWT_RX.finditer(text):
        token = m.group(0)
        segments = token.split(".")
        header = _b64url_json(segments[0])
        payload = _b64url_json(segments[1]) if len(segments) > 1 else None
        if header is None or payload is None:
            continue
        fp = fingerprint(token)
        if fp in seen:
            continue
        seen.add(fp)
        exp, iat, nbf = _number(payload.get("exp")), _number(payload.get("iat")), _number(payload.get("nbf"))
        age_hours: float | None = None
        if exp is not None and iat is not None:
            age_hours = round((exp - iat) / 3600.0, 2)
        elif exp is not None and now is not None:
            age_hours = round((exp - now) / 3600.0, 2)
        aud = payload.get("aud")
        if isinstance(aud, list):
            aud = ",".join(str(a) for a in aud)
        info: dict[str, Any] = {
            "where": where, "alg": str(header.get("alg") or "") or None, "typ": header.get("typ"), "exp": exp, "iat": iat, "nbf": nbf,
            "aud": str(aud) if aud is not None else None, "age_hours": age_hours, "kid": header.get("kid"), "claims_text": None, "fp": fp,
            "signed": (len(segments) > 2 and bool(segments[2])) or text[m.end():m.end() + 8] == "<masked:",
        }
        if mode == "partial":
            marker_list = [str(mk) for mk in markers if str(mk).strip()]
            claims = _mask_pii_claims(dict(payload), marker_list)
            for key in ("iss", "sub"):
                if key in claims and claims[key] is not None and not is_placeholder(str(claims[key])):
                    claims[key] = masked(len(str(claims[key])))
            claims_text = json.dumps(claims, ensure_ascii=False, separators=(",", ":"))
            claims_text, _hits, _markers = mask_body_text(claims_text, content_type="application/json", markers=marker_list, patterns=patterns,
                                                          location="JWT claims", mode=mode)
            info["claims_text"] = claims_text[:CLAIMS_TEXT_LIMIT]
        elif mode == "off":
            claims_text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
            info["claims_text"] = claims_text[:CLAIMS_TEXT_LIMIT].encode("utf-8", "replace").decode("utf-8")
        out.append(info)
        if len(out) >= MAX_JWT:
            break
    return out


# ---------------------------------------------------------------------------- 바이너리

def scan_binary_runs(data: bytes, limit: int) -> list[str]:
    """바이너리 앞 limit 바이트의 출력 가능 구간(6자 이상 ASCII/UTF-8) 목록."""
    if not data:
        return []
    runs: list[str] = []
    for m in _PRINTABLE_RUN_RX.finditer(bytes(data[:max(0, int(limit))])):
        runs.append(m.group(0).decode("utf-8", "replace"))
        if len(runs) >= 500:
            break
    return runs


def is_binary_content_type(content_type: str) -> bool:
    ct = content_type.split(";", 1)[0].strip().lower()
    return ct.startswith(("image/", "audio/", "video/", "font/", "model/")) or ct in {
        "application/octet-stream", "application/pdf", "application/zip", "application/gzip", "application/x-tar", "application/wasm",
        "application/x-protobuf", "application/protobuf", "application/grpc", "application/grpc+proto", "application/x-msgpack",
        "application/msgpack", "application/cbor", "application/vnd.android.package-archive"}


# ---------------------------------------------------------------------------- 본문

def _json_keys(text: str) -> list[str]:
    try:
        value = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return []
    keys: list[str] = []

    def walk(node: Any, depth: int) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                keys.append(str(k))
                if depth < 2:
                    walk(v, depth + 1)
        elif isinstance(node, list) and depth < MAX_JSON_DEPTH:      # 깊은 중첩 배열이 재귀 한도를 넘겨 플로우 전체가 버려지지 않게
            for item in node[:20]:
                walk(item, depth + 1)

    walk(value, 0)
    return keys


def process_body(body: Any, *, side: str, markers: Iterable[str] = (), patterns: Iterable[dict[str, str]] | None = None,
                 body_preview: int = 4096, body_limit: int = 262144, scan_binary: bool = True, mode: str = "full",
                 now: float | None = None) -> tuple[dict[str, Any], str | None, list[str], list[str], list[dict[str, Any]], list[str]]:
    """수집기/파서의 본문 서술자 → (Body 사전, 저장할 전체 본문(파일용, off 는 원문·그 밖은 마스킹) 또는 None, sensitive_hits, marker 라벨,
    jwt 정보, JSON 키 목록)."""
    b = body if isinstance(body, dict) else {}
    present = bool(b.get("present", False))
    streamed = bool(b.get("streamed", False))
    size = b.get("size")
    size = int(size) if isinstance(size, (int, float)) and not isinstance(size, bool) and size >= 0 else None
    sha = b.get("sha256") or None
    content_type = str(b.get("content_type") or "")
    encoding = b.get("encoding") or None
    truncated = bool(b.get("truncated", False))
    text = b.get("text")
    location = f"{side} 본문"
    if not present or text is None:
        return (Body(present=present, streamed=streamed, size=size, sha256=sha, content_type=content_type, encoding=None,
                     truncated=truncated, preview="", file=None).to_dict(), None, [], [], [], [])
    text = str(text)
    if encoding == "base64" or (encoding is None and is_binary_content_type(content_type)):
        try:
            raw = base64.b64decode(text, validate=False)
        except (binascii.Error, ValueError):
            raw = b""
        if size is None:
            size = len(raw)
        if sha is None and raw:
            sha = hashlib.sha256(raw).hexdigest()
        hits: list[str] = []
        marker_hits: list[str] = []
        if scan_binary and raw:
            for run in scan_binary_runs(raw, body_preview):
                run_masked, mh = mask_markers(run, markers)
                run_masked, sh = mask_sensitive(run_masked, patterns, location=location, mode=_judge_mode(mode), raw=run)
                shown = run if mode == "off" else run_masked
                for label in mh:                          # 발췌는 마커·JWT·민감 패턴 마스킹이 모두 끝난 구간에서 (off 는 원문)
                    hits.append(f"[마커 {label}] {location}: {shown[:EXCERPT_LIMIT]} {BINARY_NOTE}")
                marker_hits.extend(mh)
                hits.extend(f"{h} {BINARY_NOTE}" for h in sh)
                if len(hits) >= MAX_HITS:
                    break
        preview = f"<binary {size if size is not None else len(raw)} bytes>"
        return (Body(present=True, streamed=False, size=size, sha256=sha, content_type=content_type, encoding="base64",
                     truncated=truncated, preview=preview, file=None).to_dict(), None, hits[:MAX_HITS], _dedupe(marker_hits), [], [])
    if size is None and not truncated:               # 잘린 본문(수집기 상한)의 전체 크기는 알 수 없음 → None 유지
        size = len(text.encode("utf-8", "replace"))
    if sha is None:
        sha = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    jwts = extract_jwt_info(text, location, mode=mode, markers=markers, now=now, patterns=patterns)
    limited = text[:body_limit]
    masked_full, sensitive_hits, marker_hits = mask_body_text(limited, content_type=content_type, markers=markers, patterns=patterns,
                                                              location=location, mode=_judge_mode(mode))
    judged_preview = masked_full[:body_preview]
    if mode == "off":
        masked_full = limited
    keys = _json_keys(limited) if "json" in content_type.lower() or limited.lstrip()[:1] in ("{", "[") else []
    preview = escape_controls(masked_full[:body_preview], TEXT_CONTROL_CHARS_RX)   # 미리보기는 표시용: 제어 문자는 표기로 (줄바꿈·탭·CR 유지)
    out = Body(present=True, streamed=False, size=size, sha256=sha, content_type=content_type, encoding="utf-8",
               truncated=truncated or len(text) > body_limit, preview=preview, file=None).to_dict()
    if mode == "off" and len(limited) > body_preview:   # 긴 토큰 때문에 full 미리보기에만 들어오는 키 이름 (flow.update 판정용)
        key_rx = JSON_KEY_RX if limited.lstrip()[:1] in ("{", "[") else FORM_KEY_RX
        seen = set(key_rx.findall(limited[:body_preview]))
        hidden = _dedupe(k for k in key_rx.findall(judged_preview) if k not in seen)
        if hidden:
            out["preview_keys"] = hidden
    return out, masked_full, sensitive_hits, marker_hits, jwts, keys


# ---------------------------------------------------------------------------- 플로우 전체

def _header_get(headers: Iterable[Iterable[Any]], name: str) -> list[str]:
    name = name.lower()
    out: list[str] = []
    for pair in headers or []:
        try:
            if str(pair[0]).lower() == name:
                out.append("" if pair[1] is None else str(pair[1]))
        except (TypeError, IndexError, KeyError):
            continue
    return out


def _is_ip_literal(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _credential_markers(name: str, value: str, markers: list[str]) -> list[str]:
    """자격증명 헤더 원문(마스킹 전)의 입력 마커 라벨: 값 전체(원문·URL 인코딩·JSON 이스케이프·base64 토큰, JWT 클레임 포함)와
    Basic 자격증명(user:pass base64 해제). 값은 돌려주지 않는다."""
    if not markers or not value or is_placeholder(value):
        return []
    labels = [marker_label(k, encoding) for k, encoding in match_markers(value, markers)]
    low = name.strip().lower()
    if low in ("authorization", "proxy-authorization"):
        scheme, sep, rest = value.partition(" ")
        rest = rest.strip()
        if sep and scheme.lower() == "basic" and rest and not is_placeholder(rest):
            try:
                decoded = base64.b64decode(rest + "=" * (-len(rest) % 4)).decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                decoded = ""
            labels += [marker_label(k, "base64") for k, _encoding in match_markers(decoded, markers)]
    return _dedupe(labels)


def _mask_plain_headers(headers: list[list[str]], markers: Iterable[str], patterns: Iterable[dict[str, str]] | None, side: str,
                        *, mode: str = "full") -> tuple[list[list[str]], list[str], list[str], list[str]]:
    """헤더 목록 마스킹 → (헤더, sensitive_hits, marker 라벨, URL 토큰 키 '키(헤더)' 목록).

    자격증명 헤더는 원문에서 마커만 판정한 뒤 mask_header_value 로 가린다. 그 밖의 헤더 값은 URL(절대 URL, URL 헤더는 상대 참조 포함) →
    마커 → JWT·민감 패턴 순으로 가린다. 마커 발췌는 모든 마스킹이 끝난 값으로 남긴다. off 는 헤더와 발췌가 원문이고 판정은 같다."""
    level = _judge_mode(mode)
    marker_list = [str(m) for m in markers if str(m).strip()]
    out: list[list[str]] = []
    sensitive_hits: list[str] = []
    marker_hits: list[str] = []
    token_params: list[str] = []
    for name, raw in headers:
        value = raw
        location = f"{side} 헤더 {name}"
        if header_needs_mask(name):
            labels = _credential_markers(name, value, marker_list)
            masked_value = value if mode == "off" else mask_header_value(name, value)
            out.append([name, masked_value])
            if labels:
                marker_hits.extend(labels)
                sensitive_hits.append(f"[마커 {', '.join(labels)}] {location}: {masked_value[:EXCERPT_LIMIT]}")
            continue
        value, url_info = mask_urls_in_text(value, marker_list, patterns, mode=level, whole=name.strip().lower() in URL_HEADERS,
                                            location=f"{location} URL")
        value, mh = mask_markers(value, marker_list)
        value, sh = mask_sensitive(value, patterns, location=location, mode=level, raw=raw)
        if mode == "off":
            value = raw
        labels = _dedupe(list(url_info["markers"]) + mh)
        if labels:
            marker_hits.extend(labels)
            sensitive_hits.append(f"[마커 {', '.join(labels)}] {location}: {value[:EXCERPT_LIMIT]}")
        sensitive_hits.extend(url_info["sensitive_hits"])
        sensitive_hits.extend(sh)
        for key in url_info["token_params"]:
            label = f"{key}({name})"
            if label not in token_params:
                token_params.append(label)
        out.append([name, value])
    return out, sensitive_hits, _dedupe(marker_hits), token_params


def mask_error_text(msg: Any, *, markers: Iterable[str] = (), patterns: Iterable[dict[str, str]] | None = None, mode: str = "full"
                    ) -> tuple[str, list[str], list[str]]:
    """오류 문구 마스킹 (mitmproxy 오류는 요청 줄·URL 원문을 담을 수 있다): URL → 마커 → JWT·민감 패턴 → (문구 ≤ 400자, sensitive_hits,
    marker 라벨). off 는 문구와 발췌가 원문."""
    marker_list = [str(m) for m in markers if str(m).strip()]
    level = _judge_mode(mode)
    raw = text = str(msg if msg is not None else "")[:ERROR_SCAN_LIMIT]
    text, url_info = mask_urls_in_text(text, marker_list, patterns, mode=level, location="오류 메시지 URL")
    text, mh = mask_markers(text, marker_list)
    text, sh = mask_sensitive(text, patterns, location="오류 메시지", mode=level, raw=raw)
    if mode == "off":
        text = raw
    labels = _dedupe(list(url_info["markers"]) + mh)
    hits = list(url_info["sensitive_hits"]) + sh
    if labels:
        hits.insert(0, f"[마커 {', '.join(labels)}] 오류 메시지: {text[:EXCERPT_LIMIT]}")
    return text[:ERROR_MSG_LIMIT], hits, labels


def _jwt_identity(info: dict[str, Any]) -> tuple[Any, ...]:
    """같은 토큰인지 보는 키 (where 는 제외: 애드온과 서버가 위치 이름을 다르게 붙인다)."""
    return (str(info.get("alg") or "").lower(), str(info.get("typ")), _number(info.get("exp")), _number(info.get("iat")), _number(info.get("nbf")),
            str(info.get("aud") or "")[:120], str(info.get("kid")))             # 애드온은 aud 를 120자까지만 보낸다


def _merge_derived(derived: Any, jwts: list[dict[str, Any]], tag: Any, has_request: bool, *, mode: str = "full") -> None:
    """애드온의 derived 블록(전송 전 마스킹으로 저장 원문에서 사라진 JWT·토큰 쿼리 키)을 파생 정보에 합친다.

    full 모드는 JWT 를 <masked:N> 으로 보내므로 서버가 다시 추출할 수 없고, 토큰 쿼리 키가 아닌 이름 아래의 JWT 값도 가려진다.
    서버가 이미 찾은 토큰(partial 모드의 header.claims.<masked:N>)과는 alg/typ/exp/iat/nbf/aud/kid 로 중복을 걸러 두 번 세지 않는다.
    off 는 서버가 원문에서 모든 토큰을 다시 찾는다: 송신 쪽이 None 으로 보내는 문자열 시각("exp": "1700003600")은 빼고 비교한다.
    """
    if not isinstance(derived, dict):
        return
    known = {_jwt_identity(j) for j in jwts}
    found = list(known) if mode == "off" else []
    for entry in derived.get("jwt") or []:
        if not isinstance(entry, dict) or len(jwts) >= MAX_JWT:
            continue
        key = _jwt_identity(entry)
        if key in known or any(k[:2] + k[5:] == key[:2] + key[5:] and all(a in (None, b) for a, b in zip(key[2:5], k[2:5])) for k in found):
            continue
        known.add(key)
        exp, iat = _number(entry.get("exp")), _number(entry.get("iat"))
        age = _number(entry.get("age_hours"))
        if age is None and exp is not None and iat is not None:
            age = round((exp - iat) / 3600.0, 2)
        jwts.append({"where": str(entry.get("where") or "unknown"), "alg": str(entry.get("alg") or "") or None, "typ": entry.get("typ"),
                     "exp": exp, "iat": iat, "nbf": _number(entry.get("nbf")), "aud": str(entry["aud"]) if entry.get("aud") is not None else None,
                     "age_hours": age, "kid": entry.get("kid"), "claims_text": None, "fp": None, "signed": bool(entry.get("signed", True))})
    if has_request and any(str(k) for k in (derived.get("token_params") or []) if k):
        tag("token_in_url")


def _note_public_key(key: str, value: str, out: list[str]) -> None:
    """토큰 키(TOKEN_PARAM_RX)의 값이 공개 API 키 형식이면 키 이름을 out 에 기록한다 (값은 싣지 않는다)."""
    if TOKEN_PARAM_RX.match(key) and PUBLIC_API_KEY_RX.match(value.strip()) and key not in out:
        out.append(key)


def derive_and_mask(flow_dict: dict[str, Any], *, mode: str = "full", markers: Iterable[str] = (), body_preview: int = 4096,
                    body_limit: int = 262144, scan_binary: bool = True, patterns: Iterable[dict[str, str]] | None = None,
                    now: float | None = None) -> Flow:
    """정규화 플로우 사전(마스킹 전) → Flow. 파생 정보(JWT, 토큰 키, 태그)를 먼저 계산하고 저장값을 마스킹한다 (off 는 원문 저장, 파생 정보·
    태그·마커 라벨·플로우 id 는 full 과 같음).

    전체 본문은 flow.full_bodies['request'|'response'] 에 담겨 저장소가 파일로 쓴 뒤 비운다. host_class/attribution/ca_trust/
    bypass_active 는 서비스가 채운다. 저장값의 자리표시자를 찾지 않고도 판정할 수 있게 가린 값이 든 쿼리 키는 extra.url_secret_params,
    URL 의 마커 라벨은 extra.url_markers 에 남긴다.
    """
    fd = dict(flow_dict)
    kind = str(fd.get("kind") or "http")
    marker_list = [str(m) for m in markers if str(m).strip()]
    tags: list[str] = []
    jwts: list[dict[str, Any]] = []
    sensitive_hits: list[str] = []
    marker_hits: list[str] = []
    full_bodies: dict[str, str] = {}
    client = dict(fd.get("client") or {})
    server = dict(fd.get("server") or {})
    source = dict(fd.get("source") or {})
    source.setdefault("tool", "unknown")
    source.setdefault("version", None)
    source.setdefault("kind", "live")
    source.setdefault("file", None)
    source.setdefault("index", None)
    source.setdefault("listener", None)
    ts = float(fd.get("ts") or 0.0)
    ts_end = fd.get("ts_end")
    ts_end = float(ts_end) if isinstance(ts_end, (int, float)) and not isinstance(ts_end, bool) else None
    if now is None:
        now = ts

    def tag(name: str) -> None:
        if name not in tags:
            tags.append(name)

    req_raw = fd.get("request")
    request: dict[str, Any] | None = None
    req_sha: str | None = None
    version_request = False
    header_tokens: list[str] = []
    public_keys: list[str] = []
    url_secrets: list[str] = []
    url_markers: list[str] = []
    judged_path = judged_url = ""                  # 태그·id 판정용 가린 경로·URL (저장값이 원문이어도 같은 결과)
    if isinstance(req_raw, dict):
        headers_raw = [[str(p[0]), "" if p[1] is None else str(p[1])] for p in (req_raw.get("headers") or []) if isinstance(p, (list, tuple)) and len(p) >= 2]
        auth_fp: str | None = None
        for name, value in headers_raw:
            low = name.lower()
            if low == "authorization":
                scheme, sep, rest = value.partition(" ")
                secret = rest.strip() if sep else value
                if scheme.lower() == "basic" and sep:
                    tag("basic_auth")
                if secret and not is_placeholder(secret):
                    auth_fp = auth_fp or fingerprint(secret)
            elif low == "cookie":
                if auth_fp is None and value and not is_placeholder(value):
                    auth_fp = fingerprint(value)
            if "eyJ" in value:                      # 애드온과 같은 위치 이름: authorization·cookie·header:<이름>
                where = low if low in ("authorization", "cookie") else f"header:{low}"
                jwts.extend(extract_jwt_info(value, where, mode=mode, markers=marker_list, now=now, patterns=patterns))
        masked_headers, hh, mh, ht = _mask_plain_headers(headers_raw, marker_list, patterns, "요청", mode=mode)
        sensitive_hits.extend(hh)
        marker_hits.extend(mh)
        header_tokens.extend(ht)
        scheme = str(req_raw.get("scheme") or "").lower()
        host = str(req_raw.get("host") or server.get("host") or "")
        port = req_raw.get("port")
        url = str(req_raw.get("url") or "")
        if not url and host:
            port_text = f":{port}" if port and port not in (80, 443) else ""
            url = f"{scheme or 'http'}://{host}{port_text}{req_raw.get('path') or '/'}"
        url_parts = _split_observed_url(url)
        query_source = req_raw.get("query")
        for pair in query_source or []:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2 and pair[1]:
                jwts.extend(extract_jwt_info(str(pair[1]), "query", mode=mode, markers=marker_list, now=now, patterns=patterns))
                if key_matches(VERSION_FIELD_RX, str(pair[0])):
                    version_request = True
                _note_public_key(str(pair[0]), str(pair[1]), public_keys)
        if query_source is None:
            for key, value in parse_qsl(url_parts.query, keep_blank_values=True):
                jwts.extend(extract_jwt_info(value, "query", mode=mode, markers=marker_list, now=now, patterns=patterns))
                if key_matches(VERSION_FIELD_RX, key):
                    version_request = True
                _note_public_key(key, value, public_keys)
        stored_url, info = mask_url(url, marker_list, patterns, query=query_source, mode=mode, parts=url_parts)
        judged_path, judged_url = info["masked_path"] or "/", info["masked_url"]
        url_secrets = _dedupe(k for k, v in info["masked_query"] if v.startswith(("<masked:", "<marker:")))
        url_markers = list(info["markers"])
        if info["token_params"]:
            tag("token_in_url")
        if info["markers"]:
            marker_hits.extend(info["markers"])
            sensitive_hits.append(f"[마커 {', '.join(info['markers'])}] URL 쿼리: {info['path'][:EXCERPT_LIMIT]}")
        sensitive_hits.extend(info["sensitive_hits"])
        body_dict, full, bh, bm, bj, body_keys = process_body(req_raw.get("body"), side="요청", markers=marker_list, patterns=patterns,
                                                              body_preview=body_preview, body_limit=body_limit, scan_binary=scan_binary,
                                                              mode=mode, now=now)
        sensitive_hits.extend(bh)
        marker_hits.extend(bm)
        jwts.extend(bj)
        if full is not None:
            full_bodies["request"] = full
        req_sha = body_dict.get("sha256")
        if any(key_matches(VERSION_FIELD_RX, k) for k in body_keys):
            version_request = True
        request = {
            "method": str(req_raw.get("method") or "GET").upper(), "scheme": scheme, "host": host,
            "port": int(port) if isinstance(port, (int, float)) and not isinstance(port, bool) else (443 if scheme in ("https", "wss") else 80),
            "path": info["path"] or "/", "query": info["query"], "url": stored_url,
            "http_version": str(req_raw.get("http_version") or ""), "headers": masked_headers, "body": body_dict,
            "auth_fp": auth_fp, "auth_fp_key": FP_KEY_ID if auth_fp else None,
        }
        browser_har = bool((source.get("extra") or {}).get("browser"))
        if kind == "http" and scheme == "http":
            tag("cleartext")
        elif kind == "http" and scheme == "https" and not browser_har:
            tag("decrypted")
        elif kind == "websocket" and scheme in ("ws", "http"):
            tag("ws_cleartext")
        elif kind == "websocket" and not browser_har:
            tag("decrypted")
        if host and _is_ip_literal(host):
            tag("ip_literal")

    resp_raw = fd.get("response")
    response: dict[str, Any] | None = None
    version_response = False
    if isinstance(resp_raw, dict):
        headers_raw = [[str(p[0]), "" if p[1] is None else str(p[1])] for p in (resp_raw.get("headers") or []) if isinstance(p, (list, tuple)) and len(p) >= 2]
        for raw_cookie in _header_get(headers_raw, "set-cookie"):
            attrs = parse_cookie_attrs(raw_cookie)
            if COOKIE_NAME_RX.search(attrs["name"] or ""):
                if not attrs["secure"]:
                    tag("cookie_insecure")
                if not attrs["httponly"]:
                    tag("cookie_nohttponly")
                if not attrs["samesite"]:
                    tag("cookie_nosamesite")
        for name, value in headers_raw:
            if "eyJ" in value:
                low = name.lower()
                jwts.extend(extract_jwt_info(value, low if low == "set-cookie" else f"header:{low}", mode=mode, markers=marker_list, now=now,
                                             patterns=patterns))
        masked_headers, hh, mh, ht = _mask_plain_headers(headers_raw, marker_list, patterns, "응답", mode=mode)
        sensitive_hits.extend(hh)
        marker_hits.extend(mh)
        header_tokens.extend(t for t in ht if t not in header_tokens)
        status = resp_raw.get("status")
        status = int(status) if isinstance(status, (int, float)) and not isinstance(status, bool) else None
        body_dict, full, bh, bm, bj, body_keys = process_body(resp_raw.get("body"), side="응답", markers=marker_list, patterns=patterns,
                                                              body_preview=body_preview, body_limit=body_limit, scan_binary=scan_binary,
                                                              mode=mode, now=now)
        sensitive_hits.extend(bh)
        marker_hits.extend(bm)
        jwts.extend(bj)
        if full is not None:
            full_bodies["response"] = full
        content_type = str(body_dict.get("content_type") or "").lower()
        if "json" in content_type and body_keys:
            if any(key_matches(VERSION_RESPONSE_RX, k) for k in body_keys):
                version_response = True
            pii_keys = [k for k in body_keys if PII_JSON_KEY_RX.match(k)]
            if len(pii_keys) >= 2 or (bh and pii_keys):
                tag("plaintext_json")
        cache_control = " ".join(_header_get(headers_raw, "cache-control")).lower()
        authenticated = request is not None and (request.get("auth_fp") is not None or bool(_header_get(headers_raw, "set-cookie"))
                                                 or LOGIN_PATH_RX.search(judged_path) is not None)
        if authenticated and status is not None and 200 <= status < 300 and "json" in content_type and "no-store" not in cache_control:
            tag("no_store_missing")
        response = {"status": status, "reason": str(resp_raw.get("reason") or ""), "http_version": str(resp_raw.get("http_version") or ""),
                    "headers": masked_headers, "body": body_dict}

    error_raw = fd.get("error")
    error: dict[str, Any] | None = None
    if isinstance(error_raw, dict) and error_raw.get("msg"):
        err_ts = error_raw.get("ts", error_raw.get("timestamp"))
        err_msg, eh, em = mask_error_text(error_raw.get("msg"), markers=marker_list, patterns=patterns, mode=mode)
        sensitive_hits.extend(eh)
        marker_hits.extend(em)
        error = {"msg": err_msg, "ts": float(err_ts) if isinstance(err_ts, (int, float)) and not isinstance(err_ts, bool) else ts}

    websocket_raw = fd.get("websocket")
    websocket: dict[str, Any] | None = None
    if isinstance(websocket_raw, dict):
        samples: list[dict[str, Any]] = []
        unread = 0                                # 앱이 보낸 메시지 중 끝까지 대조하지 못한 것: 바이너리 프레임, 수집기·상한에서 잘린 텍스트
        for sample in (websocket_raw.get("samples") or [])[:WEBSOCKET_SAMPLE_LIMIT]:
            if not isinstance(sample, dict):
                continue
            text = sample.get("text")
            size = sample.get("size")
            if sample.get("encoding") == "base64" or text is None:
                shown = f"<binary {size if size is not None else 0} bytes>"
                unread += 1 if sample.get("from_client") else 0
            else:
                # 메시지 전체를 대조한 뒤 표본만 미리보기 길이로 자른다 (앞부분만 대조하면 뒤쪽 마커를 놓친다)
                shown, sh, mh = mask_body_text(str(text)[:body_limit], markers=marker_list, patterns=patterns, location="WebSocket 메시지", mode=mode)
                shown = escape_controls(shown[:body_preview], TEXT_CONTROL_CHARS_RX)   # 표본은 표시용: 제어 문자는 표기로
                unread += 1 if sample.get("from_client") and (sample.get("truncated") or len(str(text)) > body_limit) else 0
                sensitive_hits.extend(sh)
                marker_hits.extend(mh)
            samples.append({"from_client": bool(sample.get("from_client")), "text": shown, "size": size})
        websocket = {"messages": int(websocket_raw.get("messages") or 0), "from_client": websocket_raw.get("from_client"),
                     "close_code": websocket_raw.get("close_code"), "samples": samples}
        if unread:
            websocket["unread"] = unread
        if kind == "websocket" and request is not None and "decrypted" not in tags and "ws_cleartext" not in tags:
            if request.get("scheme") in ("ws", "http"):
                tag("ws_cleartext")
            elif not (source.get("extra") or {}).get("browser"):
                tag("decrypted")

    if kind == "tls_failed":
        tag("handshake_failed")
    fd_extra = fd.get("extra") if isinstance(fd.get("extra"), dict) else {}
    if kind == "tcp" and not client.get("tls") and not fd_extra.get("payload_tls"):
        tag("cleartext")                          # TLS 통과(ignore_hosts) 연결은 첫 클라이언트 메시지가 TLS 레코드 → payload_tls, 평문 아님
    tls_version = str(client.get("tls_version") or "")
    if tls_version in LEGACY_TLS_VERSIONS:
        tag("tls_legacy")
    cipher = str(client.get("cipher") or "")
    if cipher and cipher.lower() != "cipher" and WEAK_CIPHER_RX.search(cipher):
        tag("weak_cipher")
    host_for_ip = str(server.get("host") or client.get("sni") or "")
    if request is None and host_for_ip and _is_ip_literal(host_for_ip):
        tag("ip_literal")
    _merge_derived(fd.get("derived"), jwts, tag, request is not None, mode=mode)
    derived_raw = fd.get("derived") if isinstance(fd.get("derived"), dict) else {}
    for key in derived_raw.get("public_key_params") or []:        # 애드온이 전송 전 마스킹한 값의 공개 키 판정
        if str(key) and str(key) not in public_keys:
            public_keys.append(str(key))
    if header_tokens and request is not None:
        tag("token_in_url")                       # Referer·Location 등 헤더 URL 의 토큰 쿼리 키 (값은 마스킹)
    if jwts:
        tag("jwt")
        if any((j.get("alg") or "").lower() == "none" or not j.get("signed") for j in jwts):
            tag("jwt_alg_none")
        if any(j.get("exp") is None for j in jwts):
            tag("jwt_no_exp")
    if request is not None:
        path = judged_path
        lookup = request.get("host") == "itunes.apple.com" and path.startswith("/lookup")
        # 버전 확인 통신: 응답에 업데이트 필드가 있고(요청 버전 필드 또는 버전·설정 경로 동반) 또는 iTunes lookup. 요청 쪽 버전 필드만으로는
        # 태그하지 않는다 (분석용 appVersion/build 는 대부분의 API 본문에 실린다, RT-07): 요청 전용 후보는 flow.update 가 확인필요로 적는다
        on_version_path = VERSION_PATH_RX.search(path) is not None or CONFIG_PATH_RX.search(path) is not None
        if lookup or (version_response and (version_request or on_version_path)):
            tag("version_check")
    if sensitive_hits:
        tag("pii")
    marker_hits = _dedupe(marker_hits)
    if marker_hits:
        tag("marker")

    flow_id = fd.get("id")
    if not flow_id:
        dedupe_key = fd.get("dedupe_key")
        if not dedupe_key:
            if request is not None:
                dedupe_key = "|".join([kind, request["method"], judged_url, str(int(ts * 1000)), str(req_sha or ""),
                                       str((response or {}).get("status") or "")])
            else:
                dedupe_key = "|".join([kind, host_for_ip, str(server.get("port") or ""), str(int(ts))])
        flow_id = flow_id_for(str(dedupe_key))

    flow = Flow(id=str(flow_id), kind=kind, session=fd.get("session") or None, source=source, ts=ts, ts_end=ts_end, client=client,
                server=server, request=request, response=response, error=error, websocket=websocket,
                host_class=str(fd.get("host_class") or "unknown"), first_party_source=str(fd.get("first_party_source") or "none"),
                tags=tags, jwt=jwts[:MAX_JWT], sensitive_hits=sensitive_hits[:MAX_HITS], markers=marker_hits,
                ca_trust=str(fd.get("ca_trust") or "unknown"), bypass_active=[str(b) for b in (fd.get("bypass_active") or [])],
                count=int(fd.get("count") or 1), mask_mode=mode if mode in MASK_MODES else "full",
                extra=dict(fd.get("extra") or {}))
    if kind == "tcp" and not flow.extra:
        flow.extra = {k: v for k, v in (source.get("extra") or {}).items() if k in ("messages", "bytes_client", "bytes_server", "payload_tls")}
    if header_tokens:
        flow.extra["header_token_params"] = header_tokens[:20]
    if public_keys and request is not None:
        flow.extra["public_key_params"] = public_keys[:20]
    if url_secrets:
        flow.extra["url_secret_params"] = url_secrets
    if url_markers:
        flow.extra["url_markers"] = url_markers
    if marker_list and request is not None:
        flow.extra["marker_set"] = marker_set_id(marker_list)
    flow.full_bodies.update(full_bodies)
    flow.update_kind = fd.get("update_kind") or None
    return flow


__all__ = ["BROWSER_HAR_CREATORS", "MASKED_HEADERS", "TOKEN_PARAM_RX", "PUBLIC_API_KEY_RX", "SENSITIVE_JSON_KEY_RX", "JWT_RX", "WEAK_CIPHER_RX", "COOKIE_NAME_RX", "LOGIN_PATH_RX",
           "VERSION_FIELD_RX", "VERSION_RESPONSE_RX", "VERSION_PATH_RX", "CONFIG_PATH_RX", "PII_JSON_KEY_RX", "EXTRA_SENSITIVE_PATTERNS", "FLOW_SENSITIVE_PATTERNS",
           "PIN_BYPASS_GLOBS", "BINARY_NOTE", "masked", "is_placeholder", "fingerprint", "header_needs_mask", "mask_header_value",
           "mask_headers", "parse_cookie_attrs", "match_markers", "marker_label", "marker_set_id", "rescan_markers", "mask_markers", "mask_sensitive", "mask_json_keys",
           "mask_body_text", "encode_query", "mask_query_pairs", "mask_path", "mask_url", "extract_jwt_info", "scan_binary_runs",
           "is_binary_content_type", "process_body", "derive_and_mask", "mask_jwts", "mask_urls_in_text", "mask_error_text", "URL_HEADERS",
           "OIDC_PII_CLAIMS"]
