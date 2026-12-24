"""flow.* 플러그인: 프록시 트래픽 서비스의 플로우를 항목 판정으로 바꾼다 (DESIGN §6.7/§6.8, 호스트 측 점검·기기 플러그인 아님).

- flow.cleartext (NETWORK-03 판정, NETWORK-01/02 증적): 앱 귀속 http:// · ws:// · 비TLS TCP 플로우.
- flow.tls (NETWORK-03): TLS 최소 버전을 낮춘 캡처 세션(tls_floor_lowered)의 클라이언트 구간 협상 버전·취약 암호군.
- flow.pinning (NETWORK-04/05/06): 항목별 ca_trust 단계 세션(REQUIRED_TRUST)의 1차 도메인 복호화·핸드셰이크 실패 행렬.
- flow.sensitive (PRIVACY-09 판정, PRIVACY-04/AUTH-02/RESILIENCE-14 증적): 입력 마커·민감 패턴 전송.
- flow.session (AUTH-02 판정, AUTH-08 로그아웃 재사용 검토): URL 토큰·JWT·Basic·쿠키 속성·캐시 제어.
- flow.hosts (PRIVACY-10 iOS 판정, PRIVACY-07/14 검토, CODE-09 증적): 접속 호스트 분류·추적 도메인 선언·동의 전 접속.
- flow.update (CODE-04): 버전 확인 요청·응답 필드.

공통 전처리(_get_flows): 서비스 없음 → skip, 이 서버 수명에 플로우 수신·점검자 세션 시작이 모두 없으면 skip(수집 대기), 이후 세션을
선택(session: current|latest|all|unsessioned|cap-…)해 귀속 점수 ≥ min_attribution 인 플로우만 평가한다. 서비스는 ctx.traffic 으로 받는
덕 타이핑 객체이며(FlowService 또는 시험용 가짜), 이 모듈은 표준 라이브러리 전용 모듈 xraygun.flows.model 의 상수만 가져온다.
결과 data 키: session, flows, counts, flow_ids, hosts, files (+ flow.pinning 의 pinning_by_session).
"""
from __future__ import annotations

import fnmatch
import functools
import json
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable

from ..flows.model import (ATTRIBUTION_KO, BINARY_NOTE, CA_TRUST_KO, CONFIG_PATH_PATTERN, EVIDENCE_FILE_REF, KIND_KO, LEGACY_TLS_VERSIONS,
                           PIN_BYPASS_GLOBS, UPDATE_RESPONSE_PATTERN, VERSION_FIELD_PATTERN, VERSION_PATH_PATTERN, key_matches,
                           PIN_ITEMS, REQUIRED_TRUST, TOKEN_PARAM_PATTERN, TWEAKS, parse_iso)
from ..models import CheckResult, single_line
from .adb import mask_match, since_line
from .base import CheckContext, ensure_judgement, errored, register, skipped

STATUS_ORDER: dict[str, int] = {"fail": 0, "review": 1, "pass": 2}
FIRST_PARTY_CLASSES = ("first_party", "app_static")
THIRD_PARTY_CLASSES = ("third_party_sdk", "tracker")
DEFAULT_KEEP = 30
KEEP_RANGE = (1, 200)
SEEN_LIMIT = 500
FLOW_IDS_LIMIT = 20
DEFAULT_MIN_ATTRIBUTION = 0.6
SESSION_POLICIES = ("current", "latest", "all", "unsessioned")
FILES = [EVIDENCE_FILE_REF]

SKIP_DISABLED = "트래픽 수집 비활성(traffic.enabled: false) → 트래픽 점검 미수행"
SKIP_WAITING = "트래픽 수집 대기 중 → 플로우 수신 후 재평가"
ZERO_FLOWS = "세션 {id} 귀속 플로우 0건 → 기기 프록시 설정(xraygun proxy status)·프록시 도달성(xraygun proxy probe)·mitmdump 애드온 실행 여부 확인"
UNKNOWN_SESSION = "알 수 없는 캡처 세션: {id} → xraygun flows session status 로 세션 id 확인"
BELOW_NOTE = "귀속 불확실 {n}건 제외"

# flow.cleartext
CLEAR_FAIL = "앱 귀속 평문 트래픽 {n}건(http:// {m}건, ws:// {k}건, 비TLS TCP {j}건; 호스트 {hosts}) → 동일 네트워크 공격자가 요청·응답 도청·변조"
CLEAR_LOW = "평문 플로우 {n}건 관측, 귀속 신뢰도 낮음 → OS·타 앱 트래픽 가능성, 호스트별 수동 확인"
CLEAR_ALLOWED = "허용 목록 호스트 평문 {n}건 → 캡티브 포털·OCSP 등 용도 확인"
CLEAR_PASS = "앱 귀속 플로우 {n}건 전부 TLS → 평문 전송 없음"
CLEAR_PKI_LINE = "PKI 배포 평문 요청 {n}건 판정 제외 (OCSP·CRL·인증서 배포: 설계상 HTTP, 응답은 서명 검증; 호스트 {hosts})"
PKI_CONTENT_TYPES = frozenset({"application/ocsp-request", "application/ocsp-response", "application/pkix-crl", "application/pkix-cert",
                               "application/x-x509-ca-cert", "application/pkcs7-mime", "application/x-pkcs7-certificates"})

# flow.tls
TLS_NOT_LOWERED = ("협상 전부 TLS1.2 이상, 프록시 최소 버전 미하향 → 앱의 TLS1.0/1.1 수락 여부 미확인, mitmdump --set "
                   "tls_version_client_min=TLS1 적용 후 재점검 (xraygun proxy addon-path --phase tls-floor)")
TLS_FAIL = "클라이언트 구간 {versions} 협상 {n}건(호스트 {hosts}; 프록시 최소 버전 {state}, 세션 {id}) → 다운그레이드·복호화 공격 노출"
TLS_SERVER = "서버 구간 TLS {v} 협상 {n}건 → 백엔드 설정 취약, 앱 판정과 분리"
TLS_WEAK = "취약 암호군 협상 {n}건 ({ciphers}) → 레거시 암호군 허용"
TLS_PASS = "프록시 최소 버전 하향 상태에서도 전 플로우 TLS1.2 이상 협상 → 레거시 TLS 미허용 (세션 {id})"
TLS_NO_INFO = "TLS 협상 정보 0건(세션 {id}) → mitmdump 애드온의 tls_established_client 이벤트 수집 확인"
DEFAULT_WEAK_CIPHERS = r"RC4|3DES|DES|NULL|EXPORT|MD5|anon"

# flow.pinning (§6.7)
PIN_A = {
    "system": "프록시 CA 시스템 신뢰 상태에서 1차 도메인 {host} HTTPS 플로우 {n}건 복호화 → 피닝 미구현 또는 부적절 구현",
    "user": "사용자 저장소 CA 만 설치된 상태에서 {host} 플로우 {n}건 복호화 → 사용자 설치 CA 신뢰(NSC user 앵커 또는 targetSdk 24 미만)",
    "none": "프록시 CA 미신뢰 상태에서 {host} 플로우 {n}건 복호화 → 서버 인증서 검증 우회",
}
PIN_DERIVED_NOTE = " (상위 결함에 의한 파생)"
PIN_B_SYSTEM = "1차 도메인 {host} 핸드셰이크 실패 {n}건, 복호화 0건 → 피닝 적용(견고성·우회 가능성 별도)"
PIN_B_AMBIGUOUS = "{host} 핸드셰이크 실패 원인 미확정(connection closed early {n}건) → 비프록시 스택(Flutter/Cronet) 여부 확인 (MASTG-TECH-0109/0110)"
PIN_B_TLS_VERSION = ("{host} 핸드셰이크 실패 {n}건(클라이언트·프록시 TLS 버전 합의 실패) → 피닝 근거 아님, 앱 최소 TLS 버전과 프록시 하한 확인 "
                     "(flow.tls, mitmdump tls_version_client_min)")
PIN_B_UNCLASSIFIED = "{host} 핸드셰이크 실패 {n}건(원인 문구 미분류: {msg}) → 실패 원인 확인 (mitmdump 로그 대조, pin_failure_patterns 보강)"
PIN_B_USER_05 = "사용자 CA 상태에서 {host} 핸드셰이크 실패 → 시스템 앵커만 신뢰"
PIN_B_USER_06 = "사용자 CA 상태 {host} 핸드셰이크 실패 {n}건, 피닝 여부 미확정 → ca_trust=system 상태에서 재점검"
PIN_B_NONE_04 = "미신뢰 CA 상태에서 {host} 핸드셰이크 실패 {n}건 → 인증서 검증 정상"
PIN_B_NONE_NEXT = "미신뢰 CA 상태 {host} 핸드셰이크 실패 {n}건, {item} 판정 근거 아님 → ca_trust={next} 상태에서 재점검"
PIN_C = "{host} 복호화 {n}건·실패 {m}건 혼재 → 경로별 피닝 적용 범위 확인"
PIN_D_NONE = "1차 도메인 {host} 플로우·실패 모두 미관측 → 기능 미수행 또는 프록시 미경유 (xraygun proxy status·probe 확인)"
PIN_D_LOW = "1차 도메인 {host} 귀속 신뢰도 낮음 → 세션 재캡처"
PIN_D_BYPASS = "1차 도메인 {host} 복호화 플로우 {n}건이 피닝 우회 스크립트 적용 중 수집 → 판정 보류"
PIN_D_NONHTTP = ("1차 도메인 {host} TLS 협상·비HTTP 플로우 {n}건, HTTP 복호화·핸드셰이크 실패 0건 → 피닝 판정 근거 부족, 해당 기능 HTTP "
                 "요청 수행 후 재평가")
PIN_D_UNREACHABLE = "1차 도메인 {host} 미관측, 프록시 도달 실패 기록(proxy_reachable=false) → xraygun proxy probe 확인 후 재캡처"
PIN_D_STACK = "1차 도메인 {host} 미관측, 다른 호스트 플로우 {n}건 → QUIC/HTTP3 또는 비프록시 스택 사용 가능, mitmproxy WireGuard 모드 또는 MASTG-TECH-0109/0110"
PIN_UNKNOWN = "CA 신뢰 상태 미확인(unknown) → xraygun ca check 또는 flows session update --ca-trust 후 재평가"
PIN_NO_FIRST_PARTY = "1차 도메인 미지정 → traffic.first_party_hosts 또는 target.api_hosts 설정 필요"
PIN_NO_SESSION = "ca_trust={required_ko} 캡처 세션 없음 → xraygun flows session start --ca-trust {required} 후 앱 기능 수행"
PIN_TWEAKED_ONLY = "기기 전역 신뢰 변경({tweaks}) 세션만 존재 → 변경 해제 후 재캡처"
PIN_SUSPENDED = "피닝 우회 스크립트 {names} 적용 중 → 판정 보류, 해제 후 재평가"
PIN_WRONG_COLUMN = "세션 {id} 의 ca_trust={ko} 는 {item} 판정 열 아님 → ca_trust={required} 세션 캡처 후 재평가"
PIN_DERIVED = "ca_trust={lower_ko} 세션 {id} 에서 1차 도메인 {host} 플로우 {n}건 복호화 → 상위 결함에 의한 파생 ({item} 에도 성립)"
PIN_ONLY_ITEMS = "flow.pinning 은 NETWORK-04/05/06 전용 → 체크리스트 스펙 확인"
PIN_TRUST_MISMATCH = ("수락 시 CA 신뢰 상태 {values} 플로우 {n}건 판정 제외 (세션 {id} 의 ca_trust={trust} 와 불일치) → 같은 단계 플로우면 "
                      "flows session update --ca-trust {trust} --retag 로 재지정")
DEFAULT_PIN_FAILURE_PATTERNS = ("does not trust the proxy", "may not trust the proxy", "disconnected during the handshake", "unknown ca",
                                "certificate unknown", "bad certificate", "certificate verify failed", "handshake failure")
AMBIGUOUS_FAILURE_RX = re.compile(r"(?i)connection closed early")
TLS_VERSION_FAILURE_RX = re.compile(r"(?i)cannot agree on a TLS version|no protocols available|unsupported protocol|wrong version number|"
                                    r"alert protocol version|version too low")
LOWER_TRUST = {"none": (), "user": ("none",), "system": ("none", "user")}
ITEM_FOR_TRUST = {"none": "NETWORK-04", "user": "NETWORK-05", "system": "NETWORK-06"}
DECIDING = {("system", "NETWORK-06"), ("user", "NETWORK-05"), ("user", "NETWORK-06"), ("none", "NETWORK-04"), ("none", "NETWORK-05"),
            ("none", "NETWORK-06")}

# flow.sensitive
SENS_FAIL_CLEAR = "개인정보 마커가 평문/URL 쿼리로 전송 {n}건 → 로그·중간자 노출"
SENS_FAIL_THIRD = "제3자 호스트 {host} 요청에 입력 개인정보 마커 {n}건 → 미선언 제3자 공유 가능성"
SENS_REVIEW = ("개인정보·자격증명 패턴 전송 {n}건(1차 {m}건, 제3자 {k}건; 패턴 {names}; 입력 마커 일치 {j}건; 바이너리 추출 {b}건) → "
               "스토어 Data Safety/Privacy Nutrition Label 선언과 대조, 미선언 항목은 취약")
SENS_PASS = "앱 귀속 플로우 {n}건에서 개인정보·자격증명 패턴 미검출(마커 {k}개 미발견) → 전송 데이터 노출 없음(기능 범위 확인)"
SENS_NO_MARKERS = ("입력 마커 미설정(traffic.pii_markers), 앱 귀속 플로우 {n}건에서 개인정보·자격증명 패턴 미검출 → 점검자 입력값의 전송 추적 불가, "
                   "마커 설정 후 재평가")

# flow.session
SESS_FAIL_URL = "URL 쿼리에 자격증명·세션 토큰 전달 {n}건({params}) → 접근 로그·리퍼러·프록시 기록으로 토큰 노출"
SESS_FAIL_ALG = "JWT alg=none 또는 서명 없는 토큰 수락 {n}건 → 토큰 위조 가능"
SESS_BASIC = "Authorization: Basic {n}건 → 요청마다 자격증명 전송, 토큰 기반 전환 검토"
SESS_COOKIE = "세션 쿠키 Set-Cookie {name} Secure/HttpOnly 누락 {n}건 / SameSite 미지정 {m}건 → 쿠키 탈취·CSRF 노출 가능성"
SESS_JWT_AGE = "JWT exp 부재 {n}건 또는 수명 {h}시간 초과 {m}건 → 장기 토큰, 서버 측 무효화 수단 확인"
SESS_NO_STORE = "인증 응답에 Cache-Control: no-store 부재 {n}건 → URLCache/HTTP 캐시 디스크 저장 가능"
SESS_PASS = "Bearer 헤더 전송, 쿼리 토큰·취약 쿠키 속성·만료 없는 JWT 미관측 → 세션 토큰 전송 방식 적정"
SESS_NO_AUTH = "인증 토큰 전송 미관측(세션 {id}) → 로그인 기능 수행 후 재평가"
SESS_THIRD_PARTY_URL = "제3자 호스트 URL 쿼리 토큰 {n}건({params}; {hosts}) → SDK 공개 키·추적 매개변수 여부 확인, 1차 세션 토큰 판정 제외"
SESS_OAUTH_CODE = "OAuth 인가 코드 쿼리 전달 {n}건 → 표준 인가 흐름(RFC 6749 §4.1.2), 일회성·PKCE 적용 여부 확인 (세션 토큰 아님)"
SESS_PUBLIC_KEY = "공개 API 키 쿼리 전달 {n}건({params}) → 세션 토큰 아님, 키 사용 제한(패키지·번들·리퍼러·API 범위) 확인"
OAUTH_PATH_RX = re.compile(r"(?i)(?:^|/)(oauth2?|authorize|callback|redirect|openid|oidc|sso|signin-oidc)(?:/|$|\?)")
SESS_LOGOUT_REPLAY = "로그아웃 요청 이후 동일 토큰으로 2xx 응답 {n}건 → 서버 측 세션 무효화 부재 가능성, 재전송 테스트로 확정"
SESS_LOGOUT_CLEAN = "로그아웃 요청 {n}건 이후 동일 토큰 재사용 미관측 → 서버 측 무효화는 재전송 테스트(Repeater)로 확정"
SESS_LOGOUT_NONE = "로그아웃 요청 미관측(logout_paths) → 로그아웃 수행 후 재평가"
DEFAULT_LOGOUT_PATHS = r"logout|signout|sign-out|revoke"
DEFAULT_COOKIE_NAMES = r"sess|sid|token|auth|jwt"
DEFAULT_JWT_MAX_AGE_H = 24
LOGOUT_ITEMS = ("AUTH-08",)

# flow.hosts
HOSTS_FAIL = "알려진 추적 도메인 {hosts} 접속 {n}건, NSPrivacyTrackingDomains 미선언 → 추적 도메인 선언 누락"
HOSTS_REVIEW = ("접속 호스트 {n}개 분류(1차 {a}, 제3자 SDK {b}, 미분류 {c}, IP 리터럴 {d}) → 미분류 호스트 소유 확인, 추적 목록 미제공 시 "
                "tracker_list 지정")
HOSTS_CONSENT = "동의 표시 이전 분석·광고 호스트 접속 {n}건({hosts}) → 동의 전 수집 여부 확인"
HOSTS_PASS = "접속 추적 도메인 전부 NSPrivacyTrackingDomains 선언(또는 추적 도메인 접속 없음) → 추적 도메인 선언 누락 없음"
HOSTS_TRACKER_LIST_ERROR = "추적 목록 읽기 실패: {path} → tracker_list 경로·형식(DuckDuckGo TDS / Exodus JSON / 도메인 목록) 확인"
TRACKING_VERDICT_ITEMS = ("PRIVACY-10",)

# flow.update
UPDATE_PASS = "버전 확인 요청 {n}건({hosts}; 요청 필드 {fields}, 응답 필드 {resp}) → 업데이트 확인 통신 존재, 강제성은 응답 변조 후 재진입으로 확정"
UPDATE_CANDIDATE = ("버전 확인 요청 후보 {n}건({hosts}; 요청 필드 {fields}, 응답 필드 없음) → 버전 비교 응답 미관측, 강제 업데이트 응답 필드"
                    "(response_fields) 확인 후 재평가")
UPDATE_ABSENT = "버전 확인 요청 미관측(세션 {s}초) → 강제 업데이트 미구현 추정 또는 미실행 경로"
UPDATE_WAIT = "버전 확인 요청 미관측(세션 {s}초, 기준 {min}초 미만) → 세션 지속 후 재평가"
# 필드 패턴은 키 토큰 완전 일치(flows.model.key_matches), 경로·응답 규칙은 masking 의 version_check 태그와 같은 원문 (RT-07)
DEFAULT_VERSION_FIELDS = VERSION_FIELD_PATTERN
DEFAULT_RESPONSE_FIELDS = UPDATE_RESPONSE_PATTERN
VERSION_PATH_RX = re.compile(VERSION_PATH_PATTERN)
CONFIG_PATH_RX = re.compile(CONFIG_PATH_PATTERN)
DEFAULT_MIN_SESSION_S = 120

_JSON_KEY_RX = re.compile(r'"([A-Za-z_][\w.-]{0,63})"\s*:')
_FORM_KEY_RX = re.compile(r"(?:^|&)([A-Za-z_][\w.-]{0,63})=")
_HIT_LABEL_RX = re.compile(r"^\[([^\]]+)\]")
_MARKER_PLACEHOLDER = "<marker:"


# --- 공통 헬퍼 ----------------------------------------------------------------

def _safe(fn: Callable[[CheckContext, dict], Any]) -> Callable[[CheckContext, dict], Any]:
    """플러그인 내부 예외를 errored 결과로 변환 (엔진 밖으로 예외를 내보내지 않음)."""

    @functools.wraps(fn)
    def wrapper(ctx: CheckContext, params: dict) -> Any:
        try:
            return _single_line_result(fn(ctx, params or {}))
        except Exception as e:  # noqa: BLE001
            return errored(f"플러그인 내부 오류({fn.__name__}): {type(e).__name__}: {e}")

    return wrapper


def _single_line_result(result: Any) -> Any:
    """요약·증적 줄을 한 줄(줄바꿈 \\n·\\r 표기, 제어 문자 \\xNN 표기)로 정리한다: 플로우의 경로·호스트·오류 문구·본문 발췌가 Markdown 리포트의
    코드 블록을 닫거나 CLI·TUI 출력에 줄·제어 시퀀스를 끼워 넣지 못한다 (표면 쪽 이스케이프와 별개의 생성 지점 방어)."""
    if isinstance(result, CheckResult):
        result.summary = single_line(result.summary)
        result.evidence = [single_line(line) for line in result.evidence]
    return result


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    out: list[str] = []
    try:
        items = list(value)
    except TypeError:
        items = [value]
    for v in items:
        s = str(v).strip()
        if s and s not in out:
            out.append(s)
    return out


def _int(value: Any, default: int, lo: int | None = None, hi: int | None = None) -> int:
    if isinstance(value, bool):
        n = default
    else:
        try:
            n = int(value) if value is not None else default
        except (TypeError, ValueError):
            n = default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n


def _float(value: Any, default: float, lo: float = 0.0, hi: float = 1.0) -> float:
    try:
        f = float(value) if value is not None and not isinstance(value, bool) else default
    except (TypeError, ValueError):
        f = default
    return max(lo, min(hi, f))


def _bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _regex(value: Any, default: str) -> re.Pattern[str]:
    text = str(value) if value not in (None, "") else default
    try:
        return re.compile(text, re.I)
    except re.error as e:
        raise ValueError(f"정규식 오류 {text!r}: {e}") from None


def _worst(statuses: Iterable[str]) -> str:
    items = [s for s in statuses if s in STATUS_ORDER]
    return min(items, key=lambda s: STATUS_ORDER[s]) if items else "pass"


def _cut(text: Any, n: int) -> str:
    """한 줄로 정리한 뒤 절단 (줄바꿈은 \\n·\\r 표기, 제어 문자는 \\xNN 표기: 앱·서버가 만든 경로·오류 문구가 증적 줄을 끼워 넣지 못하게)."""
    s = single_line(text if text is not None else "")
    return s if len(s) <= n else s[: max(0, n - 1)] + "…"


def _norm_host(host: Any) -> str:
    text = str(host or "").strip().lower()
    if text.startswith("["):
        end = text.find("]")
        return text[:end + 1] if end > 0 else text
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.rstrip(".")


def _match_host(host: str, patterns: Iterable[str]) -> bool:
    h = _norm_host(host)
    if not h:
        return False
    for pattern in patterns or ():
        p = _norm_host(pattern)
        if p and (h == p or fnmatch.fnmatchcase(h, p) or (p.startswith("*.") and h == p[2:])):
            return True
    return False


def _host(flow: Any) -> str:
    request = _get(flow, "request") or {}
    server = _get(flow, "server") or {}
    client = _get(flow, "client") or {}
    return _norm_host(request.get("host") or server.get("host") or client.get("sni") or "")


def _tags(flow: Any) -> list[str]:
    return [str(t) for t in (_get(flow, "tags") or [])]


def _score(flow: Any) -> float:
    try:
        return float((_get(flow, "attribution") or {}).get("score") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _level(flow: Any) -> str:
    return str((_get(flow, "attribution") or {}).get("level") or "weak")


def _ts(flow: Any) -> float:
    try:
        return float(_get(flow, "ts") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _stamp(ts: float) -> str:
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "--:--:--"


def _status_code(flow: Any) -> int | None:
    value = (_get(flow, "response") or {}).get("status")
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _count(flow: Any) -> int:
    return _int(_get(flow, "count"), 1, 1)


def _join(items: Iterable[str], limit: int = 4) -> str:
    values = [str(i) for i in items if str(i)]
    if not values:
        return "-"
    shown = ", ".join(values[:limit])
    return shown + (f" 외 {len(values) - limit}개" if len(values) > limit else "")


def _session_id(sess: Any) -> str | None:
    value = _get(sess, "id")
    return str(value) if value else None


def _session_seconds(sess: Any, flows: list[Any]) -> int:
    started = parse_iso(_get(sess, "started")) if sess is not None else None
    if started is not None:
        ended = parse_iso(_get(sess, "ended")) if _get(sess, "ended") else time.time()
        return max(0, int((ended or time.time()) - started))
    stamps = [_ts(f) for f in flows if _ts(f)]
    return int(max(stamps) - min(stamps)) if len(stamps) > 1 else 0


def _flow_line(flow: Any, new: bool, detail: str = "", session_label: str | None = None) -> str:
    """`[hh:mm:ss] 종류 METHOD scheme://host:port/path → status | detail (귀속=…, 출처=…, 세션=…)`."""
    kind = str(_get(flow, "kind") or "http")
    request = _get(flow, "request") or {}
    server = _get(flow, "server") or {}
    error = _get(flow, "error") or {}
    port = request.get("port") or server.get("port")
    head = f"[{_stamp(_ts(flow))}]" + (" 신규" if new else "") + f" {KIND_KO.get(kind, kind)}"
    if request:
        target = f"{request.get('method') or '-'} {request.get('scheme') or 'http'}://{_host(flow)}:{port or '-'}{_cut(request.get('path') or '/', 120)}"
    else:
        target = f"{_host(flow) or '-'}:{port or '-'}"
    status = _status_code(flow)
    outcome = str(status) if status is not None else (_cut(error.get("msg"), 100) if error.get("msg") else "-")
    tags = _tags(flow)
    extra = detail or (", ".join(tags[:5]) if tags else "")
    count = _count(flow)
    if count > 1:
        extra = (extra + " " if extra else "") + f"×{count}"
    source = (_get(flow, "source") or {}).get("tool") or "-"
    sess = session_label if session_label is not None else (_get(flow, "session") or "없음")
    return (f"{head} {target} → {outcome}" + (f" | {extra}" if extra else "")
            + f" (귀속={ATTRIBUTION_KO.get(_level(flow), _level(flow))}, 출처={source}, 세션={sess})")


def _first_seen(ctx: CheckContext, flows: list[Any]) -> set[str]:
    """ctx.state['seen'] 에 없던 플로우 id 집합 (신규 표시용)."""
    seen = set(ctx.state.get("seen") or [])
    return {str(_get(f, "id")) for f in flows if str(_get(f, "id")) not in seen}


def _remember(ctx: CheckContext, flows: list[Any]) -> None:
    ids = [str(_get(f, "id")) for f in sorted(flows, key=_ts, reverse=True)]
    known = set(ids)
    ctx.state["seen"] = (ids + [i for i in (ctx.state.get("seen") or []) if i not in known])[:SEEN_LIMIT]
    stamps = [_ts(f) for f in flows]
    if stamps:
        ctx.state["last_ts"] = max(stamps + [float(ctx.state.get("last_ts") or 0.0)])


class _Run:
    """flow.* 공통 실행 문맥: 서비스·세션 선택·귀속 필터·1차 도메인·증적 조립."""

    def __init__(self, ctx: CheckContext, svc: Any, params: dict[str, Any]) -> None:
        self.ctx = ctx
        self.svc = svc
        self.params = params
        config = _get(svc, "config")
        default_min = _get(config, "min_attribution", DEFAULT_MIN_ATTRIBUTION)
        self.min_score = _float(params.get("min_attribution"), _float(default_min, DEFAULT_MIN_ATTRIBUTION))
        self.include_os_noise = _bool(params.get("include_os_noise"), False)
        self.keep = _int(params.get("keep"), DEFAULT_KEEP, *KEEP_RANGE)
        self.evidence_only = _bool(params.get("evidence_only"), False)
        self.ignore_hosts = _str_list(params.get("ignore_hosts"))
        self.session: Any = None
        self.selector: Any = None
        self.label = "없음"
        self.flows: list[Any] = []
        self.all_flows: list[Any] = []
        fp_param = _str_list(params.get("first_party_hosts"))
        if fp_param:
            self.first_party, self.first_party_source = fp_param, "param"
        else:
            patterns, source = self._service_first_party()
            self.first_party, self.first_party_source = patterns, source

    def _service_first_party(self) -> tuple[list[str], str]:
        fn = getattr(self.svc, "first_party_hosts", None)
        if not callable(fn):
            return [], "none"
        try:
            value = fn()
        except Exception:  # noqa: BLE001
            return [], "none"
        if isinstance(value, tuple) and len(value) == 2:
            return _str_list(value[0]), str(value[1] or "none")
        return _str_list(value), "config"

    # ---------------------------------------------------------------- 세션·플로우
    def select(self, policy: str | None = None) -> CheckResult | None:
        """공통 세션 선택 (session 파라미터). 알 수 없는 id 는 review 결과를 돌려준다."""
        policy = str(policy or self.params.get("session") or "current").strip()
        if policy == "all":
            self.session, self.selector, self.label = None, None, "전체"
            return None
        if policy == "unsessioned":
            self.session, self.selector, self.label = None, "unsessioned", "없음"
            return None
        sess = self.svc.select_session(policy)
        if sess is None:
            if policy not in SESSION_POLICIES:
                return self.result("review", UNKNOWN_SESSION.format(id=policy), [since_line(self.ctx.state)])
            self.session, self.selector, self.label = None, "unsessioned", "없음"
            return None
        self.use_session(sess)
        return None

    def use_session(self, sess: Any) -> None:
        self.session = sess
        self.selector = _session_id(sess)
        self.label = self.selector or "없음"

    def snapshot(self, selector: Any, *, include_os_noise: bool | None = None) -> tuple[list[Any], list[Any]]:
        """선택자의 (귀속 플로우, 임계값 미만 포함 전체) — 서비스 호출 1회 후 점수로 나눈다 (ignore_hosts 제외)."""
        noise = self.include_os_noise if include_os_noise is None else include_os_noise
        everything = self.svc.snapshot_for(session=selector, min_score=0.0, include_os_noise=noise)
        if self.ignore_hosts:
            everything = [f for f in everything if not _match_host(_host(f), self.ignore_hosts)]
        everything = sorted(everything, key=_ts)
        attributed = [f for f in everything if _score(f) >= self.min_score
                      and (self.include_os_noise or str(_get(f, "host_class") or "") != "os_noise")]
        return attributed, everything

    def load(self) -> None:
        """선택 세션의 플로우: 귀속 플로우(self.flows)와 임계값 미만 포함 전체(self.all_flows), ignore_hosts 제외."""
        self.flows, self.all_flows = self.snapshot(self.selector)

    @property
    def below(self) -> list[Any]:
        ids = {str(_get(f, "id")) for f in self.flows}
        return [f for f in self.all_flows if str(_get(f, "id")) not in ids]

    def zero_flows(self) -> CheckResult | None:
        if self.flows:
            return None
        summary = ZERO_FLOWS.format(id=self.label)
        below = len(self.below)
        if below:
            summary += f" ({BELOW_NOTE.format(n=below)})"
        return self.result("review", summary, self.header())

    def is_first_party(self, flow: Any) -> bool:
        host = _host(flow)
        if self.first_party:
            return _match_host(host, self.first_party)
        return str(_get(flow, "host_class") or "") in FIRST_PARTY_CLASSES

    def is_third_party(self, flow: Any) -> bool:
        if self.is_first_party(flow):
            return False
        return str(_get(flow, "host_class") or "unknown") not in FIRST_PARTY_CLASSES + ("os_noise",)

    # ---------------------------------------------------------------- 증적·결과
    def header(self) -> list[str]:
        trust = _get(self.session, "ca_trust") if self.session is not None else None
        trust_text = f" (CA {CA_TRUST_KO.get(str(trust), str(trust))})" if trust else ""
        below = len(self.below)
        line = (f"{since_line(self.ctx.state)} | 세션 {self.label}{trust_text} | 귀속 플로우 {len(self.flows)}건"
                + (f" ({BELOW_NOTE.format(n=below)}, 최소 귀속 {self.min_score:g})" if below else f" (최소 귀속 {self.min_score:g})"))
        fp = _join(self.first_party, 3) if self.first_party else "분류 기준(host_class)"
        return [line, f"1차 도메인: {fp} (출처 {self.first_party_source})"]

    def flow_lines(self, flows: list[Any], detail: Callable[[Any], str] | None = None) -> list[str]:
        new = _first_seen(self.ctx, flows)
        lines: list[str] = []
        for flow in sorted(flows, key=_ts, reverse=True)[: self.keep]:
            lines.append(_flow_line(flow, str(_get(flow, "id")) in new, detail(flow) if detail else ""))
        return lines

    def result(self, status: str, summary: str, evidence: list[str], *, flows: list[Any] | None = None,
               counts: dict[str, Any] | None = None, hosts: Iterable[str] = (), extra: dict[str, Any] | None = None) -> CheckResult:
        judgement = {"fail": "취약 동작 관측", "review": "증적 수동 확인", "pass": "관측 범위 내 이상 없음"}.get(status, "증적 수동 확인")
        text = ensure_judgement(summary, judgement)
        if self.evidence_only and status != "review":
            status = "review"
        files_line = f"증적 파일: {', '.join(FILES)}"
        lines = list(evidence)
        if files_line not in lines:
            lines.append(files_line)
        evaluated = flows if flows is not None else self.flows
        ordered = sorted(evaluated, key=_ts, reverse=True)
        data: dict[str, Any] = {
            "session": self.selector if self.selector != "unsessioned" else None,
            "flows": len(self.flows),
            "counts": dict(counts or {}),
            "flow_ids": [str(_get(f, "id")) for f in ordered[:FLOW_IDS_LIMIT]],
            "hosts": sorted({h for h in hosts if h}),
            "files": list(FILES),
        }
        if extra:
            data.update(extra)
        _remember(self.ctx, self.flows)
        return CheckResult(status=status, summary=text, evidence=lines, data=data)


def _unique_flows(flows: Iterable[Any]) -> list[Any]:
    """id 기준 중복 제거 (플로우 객체는 해시 불가 데이터클래스일 수 있다)."""
    seen: set[str] = set()
    out: list[Any] = []
    for f in flows:
        key = str(_get(f, "id"))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _service_flag(svc: Any, name: str) -> bool | None:
    value = getattr(svc, name, None)
    if callable(value):
        try:
            value = value()
        except Exception:  # noqa: BLE001
            return None
    return None if value is None else bool(value)


def _get_flows(ctx: CheckContext) -> tuple[Any, CheckResult | None]:
    """공통 전처리: 서비스 없음 → skip, 플로우 수신·점검자 세션이 모두 없으면 skip (B12/B26)."""
    svc = ctx.traffic
    if svc is None or getattr(svc, "enabled", True) is False:
        return None, skipped(SKIP_DISABLED)
    received = _service_flag(svc, "received_any")
    if received is None:
        try:
            stats = svc.stats() or {}
        except Exception:  # noqa: BLE001
            stats = {}
        received = bool(stats.get("flows") or stats.get("in_memory"))
    operator = _service_flag(svc, "operator_session_started")
    if operator is None:
        try:
            operator = any(not bool(_get(s, "auto", False)) for s in (svc.sessions() or []))
        except Exception:  # noqa: BLE001
            operator = False
    if not received and not operator:
        return None, skipped(SKIP_WAITING)
    return svc, None


def _prepare(ctx: CheckContext, params: dict[str, Any]) -> tuple[_Run | None, CheckResult | None]:
    svc, err = _get_flows(ctx)
    if err is not None:
        return None, err
    run = _Run(ctx, svc, params)
    err = run.select()
    if err is not None:
        return None, err
    run.load()
    return run, run.zero_flows()


# --- flow.cleartext --------------------------------------------------------------

def _is_pki_flow(flow: Any) -> bool:
    """OCSP·CRL·AIA 요청인지 (호스트 분류와 별개의 내용 기반 판정): 요청·응답 Content-Type 이 application/ocsp-*·pkix-crl·pkix-cert 등이거나
    .crl/.p7c/.p7b 경로. 설계상 평문이며 응답이 서명되므로 MASTG-TEST-0236 의 평문 발견 대상이 아니다 (SEM-15)."""
    for side in ("request", "response"):
        message = _get(flow, side) or {}
        body = message.get("body") or {}
        candidates = [str(body.get("content_type") or "")] + [v for k, v in _headers(message) if k == "content-type"]
        for value in candidates:
            if value.split(";", 1)[0].strip().lower() in PKI_CONTENT_TYPES:
                return True
    path = str((_get(flow, "request") or {}).get("path") or "").split("?", 1)[0].lower()
    if path.endswith((".crl", ".p7c", ".p7b")):
        return True
    from ..flows.hosts import is_pki_host      # 호출 시점 import (호스트 분류 데이터): 서비스 분류 이전 기록·가짜 서비스의 플로우도 같은 기준

    return is_pki_host(_host(flow))


def _is_cleartext(flow: Any, include_ws: bool, include_tcp: bool) -> str | None:
    kind = str(_get(flow, "kind") or "")
    tags = _tags(flow)
    if kind == "http" and "cleartext" in tags:
        return "http"
    if kind == "websocket" and "ws_cleartext" in tags:
        return "ws" if include_ws else None
    if kind == "tcp" and "cleartext" in tags:
        return "tcp" if include_tcp else None
    return None


@register("flow.cleartext", "앱 귀속 평문 트래픽(http:// · ws:// · 비TLS TCP) 관측 (MASTG-TEST-0236)", ("android", "ios"))
@_safe
def flow_cleartext(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
    run, err = _prepare(ctx, params)
    if err is not None:
        return err
    assert run is not None
    include_ws = _bool(params.get("include_websocket"), True)
    include_tcp = _bool(params.get("include_non_http"), True)
    allow = _str_list(params.get("allow_hosts_cleartext"))
    clear_all = [(f, k) for f in run.flows if (k := _is_cleartext(f, include_ws, include_tcp))]
    pki = [(f, k) for f, k in clear_all if _is_pki_flow(f)]                 # OCSP·CRL: 설계상 평문, 판정 제외 (SEM-15)
    clear = [(f, k) for f, k in clear_all if not _is_pki_flow(f)]
    allowed = [(f, k) for f, k in clear if allow and _match_host(_host(f), allow)]
    real = [(f, k) for f, k in clear if not (allow and _match_host(_host(f), allow))]
    low = [(f, k) for f in run.below if (k := _is_cleartext(f, include_ws, include_tcp)) and not _is_pki_flow(f)]
    by_kind = {"http": 0, "ws": 0, "tcp": 0}
    for f, k in real:
        by_kind[k] += _count(f)
    counts = {"cleartext": sum(_count(f) for f, _ in real), "http": by_kind["http"], "ws": by_kind["ws"], "tcp": by_kind["tcp"],
              "allowed": sum(_count(f) for f, _ in allowed), "below_threshold": sum(_count(f) for f, _ in low),
              "pki": sum(_count(f) for f, _ in pki), "tls": sum(_count(f) for f in run.flows if not _is_cleartext(f, True, True))}
    hosts = sorted({_host(f) for f, _ in real})
    lines = run.header()
    if pki:
        lines.append(CLEAR_PKI_LINE.format(n=counts["pki"], hosts=_join(sorted({_host(f) for f, _ in pki}), 4)))
    shown = [f for f, _ in real] + [f for f, _ in allowed] + [f for f, _ in low] + [f for f, _ in pki]
    if real:
        status = "fail"
        summary = CLEAR_FAIL.format(n=counts["cleartext"], m=by_kind["http"], k=by_kind["ws"], j=by_kind["tcp"], hosts=_join(hosts))
    elif allowed:
        status = "review"
        summary = CLEAR_ALLOWED.format(n=counts["allowed"])
    elif low:
        status = "review"
        summary = CLEAR_LOW.format(n=counts["below_threshold"])
    else:
        status = "pass"
        summary = CLEAR_PASS.format(n=sum(_count(f) for f in run.flows))
    lines.append(f"집계: 평문 {counts['cleartext']}건 (http {by_kind['http']}, ws {by_kind['ws']}, TCP {by_kind['tcp']}), 허용 목록 "
                 f"{counts['allowed']}건, 귀속 미달 평문 {counts['below_threshold']}건, TLS {counts['tls']}건")
    lines.extend(run.flow_lines(shown or run.flows))
    return run.result(status, summary, lines, flows=shown or run.flows, counts=counts,
                      hosts=hosts or {_host(f) for f, _ in allowed + low})


# --- flow.tls --------------------------------------------------------------------

def _legacy_set(min_version: str) -> set[str]:
    legacy = set(LEGACY_TLS_VERSIONS)
    if min_version == "TLSv1.3":
        legacy.add("TLSv1.2")
    return legacy


def _versions_label(versions: Iterable[str]) -> str:
    vs = sorted({str(v) for v in versions})
    if set(vs) <= {"TLSv1", "TLSv1.0", "TLSv1.1"}:
        return "TLSv1.0/1.1"
    return "/".join(vs)


@register("flow.tls", "TLS 최소 버전을 낮춘 캡처 세션의 클라이언트 구간 TLS 버전·취약 암호군 (MASTG-TEST-0218/0348)", ("android", "ios"))
@_safe
def flow_tls(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
    svc, err = _get_flows(ctx)
    if err is not None:
        return err
    run = _Run(ctx, svc, params)
    min_version = str(params.get("min_version") or "TLSv1.2")
    if min_version not in ("TLSv1.2", "TLSv1.3"):
        return errored(f"min_version 은 TLSv1.2 또는 TLSv1.3 (현재 값: {min_version}) → 체크리스트 스펙 확인")
    weak_rx = _regex(params.get("weak_ciphers"), DEFAULT_WEAK_CIPHERS)
    require_lowered = _bool(params.get("require_lowered"), True)
    legacy = _legacy_set(min_version)
    policy = str(params.get("session") or "current")
    lowered = True
    if policy.startswith("cap-"):
        err = run.select(policy)
        if err is not None:
            return err
        lowered = bool(_get(run.session, "tls_floor_lowered", False))
    elif require_lowered:
        sess = svc.select_session(tls_floor_lowered=True)
        if sess is None:
            lowered = False
            err = run.select(policy)
            if err is not None:
                return err
        else:
            run.use_session(sess)
    else:
        err = run.select(policy)
        if err is not None:
            return err
        lowered = bool(_get(run.session, "tls_floor_lowered", False))
    run.load()
    zero = run.zero_flows()
    if zero is not None:
        return zero
    client_legacy = [f for f in run.flows if str((_get(f, "client") or {}).get("tls_version") or "") in legacy]
    weak = [f for f in run.flows if weak_rx.search(str((_get(f, "client") or {}).get("cipher") or "")) and
            str((_get(f, "client") or {}).get("cipher") or "").lower() != "cipher"]
    versioned = [f for f in run.flows if (_get(f, "client") or {}).get("tls_version")]
    # 서버 구간은 현재 세션 기준으로 따로 본다 (앱 판정과 분리)
    current = svc.select_session("current")
    server_scope, _all = run.snapshot(_session_id(current) if current is not None else "unsessioned")
    server_legacy: dict[str, int] = {}
    for f in server_scope:
        v = str((_get(f, "server") or {}).get("tls_version") or "")
        if v in legacy:
            server_legacy[v] = server_legacy.get(v, 0) + _count(f)
    counts = {"client_legacy": sum(_count(f) for f in client_legacy), "weak_cipher": sum(_count(f) for f in weak),
              "negotiated": sum(_count(f) for f in versioned), "server_legacy": sum(server_legacy.values()), "lowered": lowered}
    lines = run.header()
    lines.append(f"프록시 최소 버전 {'하향' if lowered else '미하향'} 세션 {run.label}, 협상 기록 {counts['negotiated']}건, 기준 {min_version}")
    for v, n in sorted(server_legacy.items()):
        lines.append(TLS_SERVER.format(v=v, n=n))
    hosts = sorted({_host(f) for f in client_legacy or weak})
    if client_legacy:
        status = "fail"
        summary = TLS_FAIL.format(versions=_versions_label((_get(f, "client") or {}).get("tls_version") for f in client_legacy),
                                  n=counts["client_legacy"], hosts=_join(hosts), state="하향 상태" if lowered else "미하향 상태에서도",
                                  id=run.label)
    elif not lowered:
        status = "review"
        summary = TLS_NOT_LOWERED
    elif weak:
        status = "review"
        ciphers = sorted({str((_get(f, "client") or {}).get("cipher")) for f in weak})
        summary = TLS_WEAK.format(n=counts["weak_cipher"], ciphers=_join(ciphers, 3))
    elif not versioned:
        status = "review"
        summary = TLS_NO_INFO.format(id=run.label)
    else:
        status = "pass"
        summary = TLS_PASS.format(id=run.label)

    def detail(f: Any) -> str:
        client = _get(f, "client") or {}
        server = _get(f, "server") or {}
        return (f"client={client.get('tls_version') or '-'} cipher={client.get('cipher') or '-'} alpn={client.get('alpn') or '-'}"
                f" | server={server.get('tls_version') or '-'}")

    shown = client_legacy + [f for f in weak if f not in client_legacy] or versioned
    lines.extend(run.flow_lines(shown, detail))
    return run.result(status, summary, lines, flows=shown, counts=counts, hosts=hosts or {_host(f) for f in shown})


# --- flow.pinning ----------------------------------------------------------------

def _pin_failure_rx(params: dict[str, Any]) -> list[re.Pattern[str]]:
    raw = _str_list(params.get("pin_failure_patterns")) or list(DEFAULT_PIN_FAILURE_PATTERNS)
    out: list[re.Pattern[str]] = []
    for text in raw:
        try:
            out.append(re.compile(text, re.I))
        except re.error as e:
            raise ValueError(f"pin_failure_patterns 정규식 오류 {text!r}: {e}") from None
    return out


def _bypass_match(name: str, catalogue: dict[str, list[str]]) -> bool:
    low = str(name).lower()
    if any(fnmatch.fnmatchcase(low, p) for p in PIN_BYPASS_GLOBS):
        return True
    return bool(set(catalogue.get(str(name), [])) & set(PIN_ITEMS))


def _hook_catalogue(ctx: CheckContext) -> tuple[list[str], dict[str, list[str]]]:
    """후킹 서비스의 활성 우회 스크립트와 스크립트별 머리말 items (없으면 빈 값)."""
    hooks = ctx.hooks
    if hooks is None:
        return [], {}
    active: list[str] = []
    catalogue: dict[str, list[str]] = {}
    try:
        status = hooks.status() or {}
        active = _str_list(_get(status, "bypass_active"))
    except Exception:  # noqa: BLE001
        active = []
    try:
        for entry in hooks.scripts() or []:
            name = str(_get(entry, "name") or "")
            if name:
                catalogue[name] = _str_list(_get(entry, "items"))
    except Exception:  # noqa: BLE001
        catalogue = {}
    return active, catalogue


class _HostObs:
    def __init__(self, host: str) -> None:
        self.host = host
        self.decrypted: list[Any] = []
        self.excluded: list[Any] = []
        self.failed: list[Any] = []
        self.ambiguous: list[Any] = []
        self.other: list[Any] = []          # tls_ok·tcp (HTTP 아님)
        self.low: list[Any] = []

    @property
    def n_dec(self) -> int:
        return sum(_count(f) for f in self.decrypted)

    @property
    def n_fail(self) -> int:
        return sum(_count(f) for f in self.failed) + sum(_count(f) for f in self.ambiguous)

    @property
    def obs(self) -> str:
        if self.decrypted and (self.failed or self.ambiguous):
            return "C"
        if self.decrypted:
            return "A"
        if self.failed or self.ambiguous:
            return "B"
        return "D"


def _observe_hosts(run: _Run, sess: Any, flows: list[Any], all_flows: list[Any], fail_rx: list[re.Pattern[str]],
                   catalogue: dict[str, list[str]]) -> tuple[dict[str, _HostObs], list[Any]]:
    """세션의 1차 도메인별 관측 (복호화·제외·실패·모호·저귀속) → ({host: obs}, 제3자 플로우)."""
    tweaks = {str(t).lower() for t in _str_list(_get(sess, "tweaks"))}
    tweaked = bool(tweaks & {t.lower() for t in TWEAKS})
    hosts: dict[str, _HostObs] = {}
    third: list[Any] = []
    attributed_ids = {str(_get(f, "id")) for f in flows}
    for f in all_flows:
        host = _host(f)
        if not host:
            continue
        if not run.is_first_party(f):
            if run.is_third_party(f) and str(_get(f, "id")) in attributed_ids:
                third.append(f)
            continue
        obs = hosts.setdefault(host, _HostObs(host))
        if str(_get(f, "id")) not in attributed_ids:
            obs.low.append(f)
            continue
        kind = str(_get(f, "kind") or "")
        tags = _tags(f)
        if kind in ("http", "websocket") and "decrypted" in tags:
            bypassed = any(_bypass_match(n, catalogue) for n in _str_list(_get(f, "bypass_active")))
            if bypassed or tweaked:
                obs.excluded.append(f)
            else:
                obs.decrypted.append(f)
        elif kind == "tls_failed":
            msg = str((_get(f, "error") or {}).get("msg") or "")
            if AMBIGUOUS_FAILURE_RX.search(msg) or not any(rx.search(msg) for rx in fail_rx):
                obs.ambiguous.append(f)
            else:
                obs.failed.append(f)
        elif kind in ("tls_ok", "tcp"):
            obs.other.append(f)
    for pattern in run.first_party:                       # 지정했으나 관측되지 않은 1차 도메인(글롭 포함)도 D 칸으로 남긴다
        label = _norm_host(pattern) if "*" not in pattern else str(pattern).strip().lower()
        if label in hosts:
            continue
        if "*" in pattern and any(_match_host(h, [pattern]) for h in hosts):
            continue
        hosts[label] = _HostObs(label)
    return hosts, third


def _cell(item: str, column: str, obs: _HostObs, *, others: int, proxy_reachable: Any) -> tuple[str, str, dict[str, Any]] | None:
    """§6.7 행렬 칸: (status, 문장 틀, 틀 값) 또는 None(이 열이 항목을 판정하지 않음). 같은 틀의 호스트는 요약에서 합친다."""
    if (column, item) not in DECIDING:
        return None
    values: dict[str, Any] = {"host": obs.host, "n": obs.n_dec, "m": obs.n_fail, "item": item}
    kind = obs.obs
    if kind == "A":
        derived = ITEM_FOR_TRUST[column] != item
        return "fail", PIN_A[column] + (PIN_DERIVED_NOTE if derived else ""), values
    if kind == "B":
        values["n"] = obs.n_fail
        only_ambiguous = not obs.failed
        if only_ambiguous and (column, item) in {("system", "NETWORK-06"), ("user", "NETWORK-05"), ("none", "NETWORK-04")}:
            # 피닝 실패 문구와 맞지 않는 실패만 있는 경우: 'connection closed early' 뿐이면 비프록시 스택 안내, TLS 버전 불일치는
            # flow.tls 안내, 그 밖의 문구는 첫 문구를 인용한 중립 안내 (원인을 단정하지 않음)
            msgs = [str((_get(f, "error") or {}).get("msg") or "") for f in obs.ambiguous]
            if msgs and all(AMBIGUOUS_FAILURE_RX.search(m) for m in msgs):
                return "review", PIN_B_AMBIGUOUS, values
            if any(TLS_VERSION_FAILURE_RX.search(m) for m in msgs):
                return "review", PIN_B_TLS_VERSION, values
            values["msg"] = _quote_msg(next((m for m in msgs if m and not AMBIGUOUS_FAILURE_RX.search(m)), "") or "문구 없음")
            return "review", PIN_B_UNCLASSIFIED, values
        if column == "system":
            return "pass", PIN_B_SYSTEM, values
        if column == "user":
            return ("pass", PIN_B_USER_05, values) if item == "NETWORK-05" else ("review", PIN_B_USER_06, values)
        if item == "NETWORK-04":
            return "pass", PIN_B_NONE_04, values
        values["next"] = "user" if item == "NETWORK-05" else "system"
        return "review", PIN_B_NONE_NEXT, values
    if kind == "C":
        return "review", PIN_C, values
    if obs.excluded:
        values["n"] = sum(_count(f) for f in obs.excluded)
        return "review", PIN_D_BYPASS, values
    if obs.low:
        return "review", PIN_D_LOW, values
    if obs.other:
        values["n"] = sum(_count(f) for f in obs.other)
        return "review", PIN_D_NONHTTP, values
    if proxy_reachable is False:
        return "review", PIN_D_UNREACHABLE, values
    if others:
        values["n"] = others
        return "review", PIN_D_STACK, values
    return "review", PIN_D_NONE, values


def _quote_msg(msg: str, limit: int = 80) -> str:
    """증적·요약에 인용하는 오류 문구 (공백 정리, 화살표·느낌표·물결표 정리, 길이 제한)."""
    text = str(msg).replace("->", "→").replace("=>", "→").replace("!", "").replace("~", "")
    text = " ".join(text.split())
    return text[:limit] + ("…" if len(text) > limit else "")


def _cell_text(cell: tuple[str, str, dict[str, Any]]) -> str:
    _status, template, values = cell
    return template.format(**values)


def _trust_mismatch(sess: Any, flows: list[Any]) -> list[Any]:
    """세션의 ca_trust 와 다른(알려진) 신뢰 상태로 수락된 플로우: flows session update --ca-trust 로 세션 단계를 바꿔도 이전 단계에서 수집된
    플로우는 새 단계 판정에 쓰지 않는다 (D2). 미확인(unknown) 으로 수락된 플로우는 세션 갱신 시 서비스가 갱신 값으로 기록하므로 제외하지 않는다."""
    trust = str(_get(sess, "ca_trust") or "unknown")
    return [f for f in flows if str(_get(f, "ca_trust") or "unknown") not in ("unknown", trust)]


def _trust_mismatch_lines(sess: Any, mismatched: list[Any]) -> list[str]:
    if not mismatched:
        return []
    trust = str(_get(sess, "ca_trust") or "unknown")
    values = sorted({str(_get(f, "ca_trust") or "unknown") for f in mismatched})
    return [PIN_TRUST_MISMATCH.format(values=_join([CA_TRUST_KO.get(v, v) for v in values], 3), n=sum(_count(f) for f in mismatched),
                                      id=_session_id(sess) or "-", trust=trust)]


def _evaluate_session(run: _Run, item: str, column: str, sess: Any, fail_rx: list[re.Pattern[str]], catalogue: dict[str, list[str]]
                      ) -> tuple[dict[str, tuple[str, str, dict[str, Any]]], dict[str, _HostObs], list[Any], list[Any], list[Any]]:
    """세션 하나를 열(column)로 평가 → ({host: 칸}, 관측, 귀속 플로우, 제3자 플로우, 신뢰 상태 불일치로 제외한 플로우)."""
    flows, all_flows = run.snapshot(_session_id(sess), include_os_noise=True)
    mismatched = _trust_mismatch(sess, all_flows)
    if mismatched:
        skip = {str(_get(f, "id")) for f in mismatched}
        flows = [f for f in flows if str(_get(f, "id")) not in skip]
        all_flows = [f for f in all_flows if str(_get(f, "id")) not in skip]
    observed, third = _observe_hosts(run, sess, flows, all_flows, fail_rx, catalogue)
    others = sum(1 for f in flows if not run.is_first_party(f))
    cells: dict[str, tuple[str, str, dict[str, Any]]] = {}
    for host, obs in sorted(observed.items()):
        cell = _cell(item, column, obs, others=others, proxy_reachable=_get(sess, "proxy_reachable"))
        if cell is not None:
            cells[host] = cell
    return cells, observed, flows, third, mismatched


def _aggregate_cells(cells: dict[str, tuple[str, str, dict[str, Any]]]) -> tuple[str, str]:
    """호스트별 칸 → (fail > review > pass 집계 상태, 요약). 최악 상태에서 가장 많은 호스트가 속한 틀로 호스트·건수를 합친다."""
    status = _worst(c[0] for c in cells.values())
    groups: dict[str, list[dict[str, Any]]] = {}
    for st, template, values in cells.values():
        if st == status:
            groups.setdefault(template, []).append(values)
    if not groups:
        return status, ""
    template, members = max(groups.items(), key=lambda kv: (len(kv[1]), sum(int(v.get("n") or 0) for v in kv[1])))
    merged = dict(members[0])
    merged["host"] = _join(sorted(v["host"] for v in members), 3)
    for key in ("n", "m"):
        merged[key] = sum(int(v.get(key) or 0) for v in members)
    return status, template.format(**merged)


def _pinning_by_session(run: _Run, fail_rx: list[re.Pattern[str]], catalogue: dict[str, list[str]]) -> tuple[dict[str, dict[str, str]],
                                                                                                                  dict[str, str]]:
    """세션별(ca_trust 가 알려진 세션, 기기 전역 신뢰 변경 세션 제외) 1차 도메인 결과: 각 세션 열이 판정하는 항목 기준."""
    by_session: dict[str, dict[str, str]] = {}
    trust: dict[str, str] = {}
    try:
        sessions = list(run.svc.sessions() or [])
    except Exception:  # noqa: BLE001
        sessions = []
    excluded = {t.lower() for t in TWEAKS}
    for sess in sessions:
        column = str(_get(sess, "ca_trust") or "unknown")
        sid = _session_id(sess)
        if column not in ITEM_FOR_TRUST or not sid or {str(t).lower() for t in _str_list(_get(sess, "tweaks"))} & excluded:
            continue
        cells, _obs, _flows, _third, _mismatched = _evaluate_session(run, ITEM_FOR_TRUST[column], column, sess, fail_rx, catalogue)
        by_session[sid] = {host: cell[0] for host, cell in cells.items()}
        trust[sid] = column
    return by_session, trust


@register("flow.pinning", "CA 신뢰 단계별 캡처 세션의 1차 도메인 복호화·핸드셰이크 실패 행렬 (MASTG-TEST-0244)", ("android", "ios"))
@_safe
def flow_pinning(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
    svc, err = _get_flows(ctx)
    if err is not None:
        return err
    run = _Run(ctx, svc, params)
    item = ctx.item.id
    required = REQUIRED_TRUST.get(item)
    if required is None:
        return errored(PIN_ONLY_ITEMS)
    trust_param = str(params.get("ca_trust") or "auto").strip().lower()
    if trust_param not in ("auto", "system", "user", "none"):
        return errored(f"ca_trust 는 auto|system|user|none 중 하나 (현재 값: {trust_param}) → 체크리스트 스펙 확인")
    require_known = _bool(params.get("require_ca_trust_known"), True)
    treat_third = str(params.get("treat_third_party") or "ignore").strip().lower()
    fail_rx = _pin_failure_rx(params)
    active_bypass, catalogue = _hook_catalogue(ctx)
    suspended = [n for n in active_bypass if _bypass_match(n, catalogue)]
    by_session, trust_map = _pinning_by_session(run, fail_rx, catalogue)
    extra = {"pinning_by_session": by_session, "pinning_trust": trust_map}
    policy = str(params.get("session") or "current").strip()

    if suspended:
        current = svc.select_session("current")
        if current is not None:
            run.use_session(current)
        return run.result("review", PIN_SUSPENDED.format(names=", ".join(suspended)) + f" (세션 {run.label})",
                          [since_line(ctx.state), f"bypass_active: {', '.join(active_bypass)}"], flows=[], extra=extra)

    column = required if trust_param == "auto" else trust_param
    sess: Any = None
    if policy.startswith("cap-"):
        sess = svc.select_session(policy)
        if sess is None:
            return run.result("review", UNKNOWN_SESSION.format(id=policy), [since_line(ctx.state)], flows=[], extra=extra)
        column = str(_get(sess, "ca_trust") or "unknown")
    else:
        sess = svc.select_session(ca_trust=column, exclude_tweaks=TWEAKS)

    if sess is None:
        # 요구 단계 세션이 없을 때: 낮은 신뢰 단계 세션의 복호화는 상위 항목에도 성립 (파생 결함)
        if trust_param == "auto":
            for lower in LOWER_TRUST[required]:
                lsess = svc.select_session(ca_trust=lower, exclude_tweaks=TWEAKS)
                if lsess is None:
                    continue
                cells, observed, flows, _third, mismatched = _evaluate_session(run, ITEM_FOR_TRUST[lower], lower, lsess, fail_rx, catalogue)
                decrypted = [o for o in observed.values() if o.obs == "A"]
                if decrypted:
                    run.use_session(lsess)
                    run.flows = flows
                    host = decrypted[0].host
                    summary = PIN_DERIVED.format(lower_ko=CA_TRUST_KO.get(lower, lower), id=run.label, host=_join([o.host for o in decrypted], 3),
                                                 n=sum(o.n_dec for o in decrypted), item=item)
                    lines = run.header() + _trust_mismatch_lines(lsess, mismatched) + \
                        [f"[호스트] {o.host} 복호화 {o.n_dec}건 · 핸드셰이크 실패 {o.n_fail}건 → 열 {lower}" for o in decrypted]
                    shown = [f for o in decrypted for f in o.decrypted]
                    lines.extend(run.flow_lines(shown))
                    return run.result("fail", summary + f" (세션 {run.label})", lines, flows=shown,
                                      counts={"decrypted": sum(o.n_dec for o in decrypted), "derived_from": lower},
                                      hosts=[host] + [o.host for o in decrypted], extra=extra)
        tweaked = svc.select_session(ca_trust=column)
        if tweaked is not None:
            tweaks = ", ".join(_str_list(_get(tweaked, "tweaks"))) or "-"
            run.use_session(tweaked)
            return run.result("review", PIN_TWEAKED_ONLY.format(tweaks=tweaks) + f" (세션 {run.label})", [since_line(ctx.state)],
                              flows=[], extra=extra)
        unknown = svc.select_session(ca_trust="unknown", exclude_tweaks=TWEAKS)
        if unknown is not None and not require_known:
            sess = unknown
        else:
            current = svc.select_session("current")
            if current is not None and str(_get(current, "ca_trust") or "unknown") == "unknown":
                run.use_session(current)
                run.load()
                if run.flows:
                    return run.result("review", PIN_UNKNOWN + f" (세션 {run.label})", run.header(), flows=[], extra=extra)
            required_ko = CA_TRUST_KO.get(column, column)
            return run.result("review", PIN_NO_SESSION.format(required_ko=required_ko, required=column), [since_line(ctx.state)],
                              flows=[], extra=extra)

    run.use_session(sess)
    unknown_note: list[str] = []
    if column == "unknown" or str(_get(sess, "ca_trust") or "unknown") == "unknown":
        if require_known:
            run.load()
            return run.result("review", PIN_UNKNOWN + f" (세션 {run.label})", run.header(), flows=[], extra=extra)
        column = required if column == "unknown" else column
        unknown_note.append(f"CA 신뢰 상태 미확인 세션을 ca_trust={column} 열로 평가 (require_ca_trust_known: false)")
    run.load()
    zero = run.zero_flows()
    if zero is not None:
        zero.data.update(extra)
        return zero
    if (column, item) not in DECIDING:
        return run.result("review", PIN_WRONG_COLUMN.format(id=run.label, ko=CA_TRUST_KO.get(column, column), item=item, required=required),
                          run.header(), flows=[], extra=extra)
    cells, observed, flows, third, mismatched = _evaluate_session(run, item, column, sess, fail_rx, catalogue)
    run.flows = flows                                      # 신뢰 상태 불일치 플로우 제외 후의 귀속 플로우 (data.flows·신규 표시 기준)
    mismatch_lines = _trust_mismatch_lines(sess, mismatched)
    first_party_seen = [h for h, o in observed.items() if o.decrypted or o.failed or o.ambiguous or o.excluded or o.low or o.other]
    if not run.first_party and not first_party_seen:
        return run.result("review", PIN_NO_FIRST_PARTY + f" (세션 {run.label})", run.header() + mismatch_lines, extra=extra)
    if not cells:
        return run.result("review", PIN_NO_FIRST_PARTY + f" (세션 {run.label})", run.header() + mismatch_lines, extra=extra)
    status, summary = _aggregate_cells(cells)
    lines = run.header() + unknown_note + mismatch_lines
    for host, cell in sorted(cells.items(), key=lambda kv: (STATUS_ORDER[kv[1][0]], kv[0])):
        obs = observed[host]
        lines.append(f"[호스트] {host} 복호화 {obs.n_dec}건 · 핸드셰이크 실패 {obs.n_fail}건 · 우회 중 제외 "
                     f"{sum(_count(f) for f in obs.excluded)}건 | {cell[0]}: {_cell_text(cell)}")
    if third:
        third_hosts = sorted({_host(f) for f in third})
        if treat_third == "evidence":
            lines.append(f"제3자 호스트 {len(third_hosts)}개 판정 제외(MASTG-TEST-0244 범위): {_join(third_hosts, 6)}")
        else:
            lines.append(f"제3자 호스트 {len(third_hosts)}개 판정 제외")
    shown = [f for o in observed.values() for f in (o.decrypted + o.failed + o.ambiguous + o.excluded)]
    if treat_third == "evidence":
        shown += third
    lines.extend(run.flow_lines(shown))
    counts = {"decrypted": sum(o.n_dec for o in observed.values()), "handshake_failed": sum(o.n_fail for o in observed.values()),
              "excluded_bypass": sum(_count(f) for o in observed.values() for f in o.excluded), "hosts": len(cells),
              "column": column, "by_host": {h: cell[0] for h, cell in cells.items()}}
    return run.result(status, summary + f" (세션 {run.label})", lines, flows=shown, counts=counts, hosts=list(cells), extra=extra)


# --- flow.sensitive ----------------------------------------------------------------

def _hit_location(hit: str) -> str:
    m = _HIT_LABEL_RX.match(hit)
    rest = hit[m.end():] if m else hit
    return rest.split(":", 1)[0]


def _hit_names(hit: str) -> list[str]:
    """'[비밀번호, 카드번호] 위치: …' → ['비밀번호', '카드번호'] (마커 표기 '[마커 …]' 포함)."""
    m = _HIT_LABEL_RX.match(hit)
    return [n.strip() for n in m.group(1).split(", ") if n.strip()] if m else []


def _flow_texts(flow: Any, scan_responses: bool) -> list[tuple[str, str]]:
    """사용자 정의 패턴 재검사 대상 (위치, 마스킹 저장 텍스트)."""
    out: list[tuple[str, str]] = []
    request = _get(flow, "request") or {}
    if request:
        out.append(("URL", str(request.get("url") or request.get("path") or "")))
        for name, value in request.get("headers") or []:
            out.append((f"요청 헤더 {name}", str(value)))
        out.append(("요청 본문", str((request.get("body") or {}).get("preview") or "")))
    if scan_responses:
        response = _get(flow, "response") or {}
        if response:
            out.append(("응답 본문", str((response.get("body") or {}).get("preview") or "")))
    for sample in (_get(flow, "websocket") or {}).get("samples") or []:
        if scan_responses or sample.get("from_client"):
            out.append(("WebSocket 메시지", str(sample.get("text") or "")))
    return out


def _custom_patterns(raw: Any) -> list[tuple[re.Pattern[str], str]]:
    out: list[tuple[re.Pattern[str], str]] = []
    if raw in (None, "", []):
        return out
    if not isinstance(raw, list):
        raise ValueError("patterns 는 {regex, desc} 목록")
    for entry in raw:
        if not isinstance(entry, dict) or not entry.get("regex"):
            raise ValueError("patterns 원소는 {regex, desc} 매핑")
        try:
            out.append((re.compile(str(entry["regex"])), str(entry.get("desc") or "사용자 패턴")))
        except re.error as e:
            raise ValueError(f"정규식 오류 {entry['regex']!r}: {e}") from None
    return out


@register("flow.sensitive", "전송 데이터의 입력 마커·개인정보·자격증명 패턴 (MASTG-TEST-0206)", ("android", "ios"))
@_safe
def flow_sensitive(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
    run, err = _prepare(ctx, params)
    if err is not None:
        return err
    assert run is not None
    scan_responses = _bool(params.get("scan_responses"), True)
    config = _get(run.svc, "config")
    scan_binary = _bool(params.get("scan_binary"), _bool(_get(config, "scan_binary"), True))
    fail_third = _bool(params.get("fail_on_third_party"), False)
    try:
        custom = _custom_patterns(params.get("patterns"))
    except ValueError as e:
        return errored(f"patterns 파라미터 오류: {e} → 체크리스트 스펙 확인")
    markers_param = params.get("pii_markers")
    marker_count = len(_str_list(markers_param)) if markers_param is not None else len(_str_list(_get(config, "pii_markers")))
    extra_markers = [m for m in _str_list(markers_param) if m not in _str_list(_get(config, "pii_markers"))] if markers_param else []

    hit_flows: list[tuple[Any, list[str], list[str], bool]] = []      # (flow, hits, markers, binary_only)
    for f in run.flows:
        hits = [str(h) for h in (_get(f, "sensitive_hits") or [])]
        if not scan_responses:
            hits = [h for h in hits if "응답" not in _hit_location(h)]
        if not scan_binary:
            hits = [h for h in hits if BINARY_NOTE not in h]
        markers = [str(m) for m in (_get(f, "markers") or [])]
        if custom or extra_markers:
            for where, text in _flow_texts(f, scan_responses):
                for rx, desc in custom:
                    m = rx.search(text)
                    if m:
                        hits.append(f"[{desc}] {where}: {_cut(text[:m.start()] + mask_match(m.group(0)) + text[m.end():], 160)}")
                for k, value in enumerate(extra_markers, 1):
                    if value and value.lower() in text.lower():
                        markers.append(f"marker:param{k}")
                        hits.append(f"[마커 param{k}] {where}: 입력 마커 원문 일치(저장 텍스트)")
        binary_hits = [h for h in hits if BINARY_NOTE in h]
        binary_only = bool(hits) and len(binary_hits) == len(hits)
        if hits or markers:
            hit_flows.append((f, hits, markers, binary_only))
    url_or_clear: list[Any] = []
    third_marker: dict[str, int] = {}
    for f, _hits, markers, binary_only in hit_flows:
        if not markers or binary_only:
            continue
        request = _get(f, "request") or {}
        in_url = _MARKER_PLACEHOLDER in str(request.get("path") or "") or _MARKER_PLACEHOLDER in str(request.get("url") or "")
        clear = "cleartext" in _tags(f) or "ws_cleartext" in _tags(f)
        if in_url or clear:
            url_or_clear.append(f)
        if run.is_third_party(f):
            third_marker[_host(f)] = third_marker.get(_host(f), 0) + _count(f)
    names: list[str] = []
    for _f, hits, markers, _b in hit_flows:
        for h in hits:
            for name in _hit_names(h):
                if not name.startswith("마커") and name not in names:
                    names.append(name)
    marker_flows = [f for f, _h, markers, _b in hit_flows if markers]
    binary_count = sum(1 for _f, hits, _m, _b in hit_flows for h in hits if BINARY_NOTE in h)
    first = sum(_count(f) for f, *_ in hit_flows if run.is_first_party(f))
    third = sum(_count(f) for f, *_ in hit_flows if not run.is_first_party(f))
    counts = {"flows_with_hits": len(hit_flows), "first_party": first, "third_party": third, "marker_flows": len(marker_flows),
              "url_or_cleartext_markers": len(url_or_clear), "binary_hits": binary_count, "markers_configured": marker_count}
    lines = run.header()
    if url_or_clear:
        status = "fail"
        summary = SENS_FAIL_CLEAR.format(n=sum(_count(f) for f in url_or_clear))
        shown = url_or_clear
    elif fail_third and third_marker:
        status = "fail"
        host, n = max(third_marker.items(), key=lambda kv: kv[1])
        summary = SENS_FAIL_THIRD.format(host=_join(sorted(third_marker), 3) if len(third_marker) > 1 else host,
                                         n=sum(third_marker.values()))
        shown = [f for f, *_ in hit_flows if _host(f) in third_marker]
    elif hit_flows:
        status = "review"
        summary = SENS_REVIEW.format(n=sum(_count(f) for f, *_ in hit_flows), m=first, k=third, names=_join(names, 4) if names else "없음",
                                     j=len(marker_flows), b=binary_count)
        shown = [f for f, *_ in hit_flows]
    elif marker_count == 0:
        status = "review"                 # 마커 없이는 '찾지 못함' 이지 '없음' 이 아니다 (MASTG-TEST-0206 은 점검자 입력값 추적, SEM-14)
        summary = SENS_NO_MARKERS.format(n=sum(_count(f) for f in run.flows))
        shown = []
    else:
        status = "pass"
        summary = SENS_PASS.format(n=sum(_count(f) for f in run.flows), k=marker_count)
        shown = []
    hits_by_id = {str(_get(f, "id")): (hits, markers) for f, hits, markers, _b in hit_flows}

    def detail(f: Any) -> str:
        hits, markers = hits_by_id.get(str(_get(f, "id")), ([], []))
        parts = []
        if markers:
            parts.append("마커 " + ", ".join(markers[:3]))
        if hits:
            parts.append(_cut(hits[0], 140))
        party = "1차" if run.is_first_party(f) else "제3자"
        return f"{party} | " + " | ".join(parts) if parts else party

    lines.append(f"집계: 검출 플로우 {len(hit_flows)}건 (1차 {first}, 제3자 {third}), 마커 일치 {len(marker_flows)}건, URL·평문 마커 "
                 f"{len(url_or_clear)}건, 바이너리 추출 {binary_count}건, 설정 마커 {marker_count}개")
    lines.extend(run.flow_lines(shown, detail))
    return run.result(status, summary, lines, flows=shown, counts=counts, hosts={_host(f) for f in shown})


# --- flow.session ----------------------------------------------------------------

def _headers(message: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for pair in (message or {}).get("headers") or []:
        try:
            out.append((str(pair[0]).lower(), str(pair[1])))
        except (TypeError, IndexError, KeyError):
            continue
    return out


def _cookie_attrs(value: str) -> dict[str, Any]:
    first, _sep, attrs = str(value).partition(";")
    info: dict[str, Any] = {"name": first.partition("=")[0].strip(), "secure": False, "httponly": False, "samesite": None}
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


def _auth_fp(flow: Any) -> str | None:
    request = _get(flow, "request") or {}
    value = request.get("auth_fp")
    return str(value) if value else None


def _classify_url_tokens(flow: Any, request: dict[str, Any], keys: list[str], header_keys: list[str]) -> tuple[list[str], list[str], list[str]]:
    """URL 토큰 키 분류 → (세션 토큰·자격증명 누출 키, OAuth 인가 코드 키, 공개 API 키) (SEM-07).

    인가 코드(code)는 인가·콜백 경로이거나 state 가 동반되거나 Location 등 헤더 URL 에 든 경우 표준 인가 응답(RFC 6749 §4.1.2)의 일회성 값으로
    본다. 공개 키는 마스킹 전 값 형식(AIza…, pk.…)으로 서비스가 flow.extra.public_key_params 에 남긴 키 이름이다."""
    public_names = {str(k).lower() for k in ((_get(flow, "extra") or {}).get("public_key_params") or [])}
    path = str(request.get("path") or "")
    has_state = False
    for pair in request.get("query") or []:
        try:
            if str(pair[0]).lower() == "state":
                has_state = True
        except (TypeError, IndexError, KeyError):
            continue
    oauth_path = OAUTH_PATH_RX.search(path.split("?", 1)[0]) is not None
    leak: list[str] = []
    oauth: list[str] = []
    public: list[str] = []
    for key in keys + header_keys:
        base = key.split("(", 1)[0].lower()
        if base in public_names:
            public.append(key)
        elif base == "code" and (oauth_path or has_state or "(" in key):
            oauth.append(key)
        else:
            leak.append(key)
    return leak, oauth, public


def _logout_mode(ctx: CheckContext, run: _Run, logout_rx: re.Pattern[str]) -> CheckResult:
    flows = sorted(run.flows, key=_ts)
    logouts = [f for f in flows if (_get(f, "request") or {}) and logout_rx.search(str((_get(f, "request") or {}).get("path") or ""))]
    replays: list[Any] = []
    for out in logouts:
        fp = _auth_fp(out)
        if not fp:
            continue
        for f in flows:
            status = _status_code(f)
            if (_ts(f) > _ts(out) and f is not out and _auth_fp(f) == fp and status is not None and 200 <= status < 300
                    and not logout_rx.search(str((_get(f, "request") or {}).get("path") or ""))):
                if f not in replays:
                    replays.append(f)
    counts = {"logout": len(logouts), "replay": sum(_count(f) for f in replays)}
    lines = run.header()
    lines.append(f"로그아웃 요청 {len(logouts)}건, 동일 토큰 재사용 2xx {counts['replay']}건 (토큰 지문 비교, 원문 미보관)")
    if replays:
        summary = SESS_LOGOUT_REPLAY.format(n=counts["replay"])
        shown = logouts + replays
    elif logouts:
        summary = SESS_LOGOUT_CLEAN.format(n=len(logouts))
        shown = logouts
    else:
        summary = SESS_LOGOUT_NONE
        shown = []
    lines.extend(run.flow_lines(shown))
    return run.result("review", summary, lines, flows=shown, counts=counts, hosts={_host(f) for f in shown})


@register("flow.session", "세션 토큰 전송 방식: URL 토큰·JWT·Basic·쿠키 속성·캐시 제어·로그아웃 이후 재사용", ("android", "ios"))
@_safe
def flow_session(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
    run, err = _prepare(ctx, params)
    if err is not None:
        return err
    assert run is not None
    try:
        token_rx = _regex(params.get("token_params"), TOKEN_PARAM_PATTERN)
        logout_rx = _regex(params.get("logout_paths"), DEFAULT_LOGOUT_PATHS)
        cookie_rx = _regex(params.get("cookie_names"), DEFAULT_COOKIE_NAMES)
    except ValueError as e:
        return errored(f"파라미터 오류: {e} → 체크리스트 스펙 확인")
    max_age = _int(params.get("jwt_max_age_hours"), DEFAULT_JWT_MAX_AGE_H, 1, 8760)
    if ctx.item.id in LOGOUT_ITEMS:
        return _logout_mode(ctx, run, logout_rx)
    url_flows: list[Any] = []
    params_seen: list[str] = []
    third_url: list[Any] = []
    third_params: list[str] = []
    oauth_flows: list[Any] = []
    public_flows: list[Any] = []
    public_params: list[str] = []
    alg_none: list[Any] = []
    basic: list[Any] = []
    cookie_bad: dict[str, list[int]] = {}
    cookie_flows: list[Any] = []
    no_exp: list[Any] = []
    long_lived: list[Any] = []
    no_store: list[Any] = []
    bearer = 0
    for f in run.flows:
        request = _get(f, "request") or {}
        tags = _tags(f)
        keys = [str(k) for k, v in (request.get("query") or []) if token_rx.search(str(k)) and str(v).startswith(("<masked:", "<marker:"))]
        header_keys = [str(k) for k in ((_get(f, "extra") or {}).get("header_token_params") or [])]   # 'code(Location)' 등 헤더 URL
        leak, oauth, public = _classify_url_tokens(f, request, keys, header_keys)
        if leak or ("token_in_url" in tags and not keys and not header_keys):
            labels = leak or ["(JWT)"]
            if run.is_first_party(f):
                url_flows.append(f)
                params_seen += [k for k in labels if k not in params_seen]
            else:
                third_url.append(f)               # 제3자 호스트의 쿼리 토큰: SDK 공개 키·추적 매개변수 가능성, 1차 세션 토큰(AUTH-02) 판정 제외
                third_params += [k for k in labels if k not in third_params]
        if oauth:
            oauth_flows.append(f)
        if public:
            public_flows.append(f)
            public_params += [k for k in public if k not in public_params]
        req_headers = _headers(request)
        auth = [v for k, v in req_headers if k == "authorization"]
        if any(v.lower().startswith("bearer ") for v in auth):
            bearer += 1
        if "basic_auth" in tags or any(v.lower().startswith("basic ") for v in auth):
            basic.append(f)
        status = _status_code(f)
        for j in _get(f, "jwt") or []:
            alg = str(_get(j, "alg") or "").lower()
            where = str(_get(j, "where") or "")
            unsigned = alg in ("none", "") or _get(j, "signed") is False
            if unsigned and (("응답" in where) or (status is not None and 200 <= status < 300)):
                if f not in alg_none:
                    alg_none.append(f)
            if _get(j, "exp") is None:
                if f not in no_exp:
                    no_exp.append(f)
            else:
                age = _get(j, "age_hours")
                if isinstance(age, (int, float)) and age > max_age and f not in long_lived:
                    long_lived.append(f)
        for k, v in _headers(_get(f, "response")):
            if k != "set-cookie":
                continue
            info = _cookie_attrs(v)
            if not info["name"] or not cookie_rx.search(info["name"]):
                continue
            entry = cookie_bad.setdefault(info["name"], [0, 0])
            if not info["secure"] or not info["httponly"]:
                entry[0] += 1
            if not info["samesite"]:
                entry[1] += 1
            if (not info["secure"] or not info["httponly"] or not info["samesite"]) and f not in cookie_flows:
                cookie_flows.append(f)
        if "no_store_missing" in tags:
            no_store.append(f)
    cookie_bad = {k: v for k, v in cookie_bad.items() if v[0] or v[1]}
    counts = {"token_in_url": sum(_count(f) for f in url_flows), "jwt_alg_none": len(alg_none), "basic": sum(_count(f) for f in basic),
              "cookie_flags": sum(v[0] for v in cookie_bad.values()), "cookie_samesite": sum(v[1] for v in cookie_bad.values()),
              "jwt_no_exp": len(no_exp), "jwt_long": len(long_lived), "no_store_missing": sum(_count(f) for f in no_store), "bearer": bearer,
              "third_party_url": sum(_count(f) for f in third_url), "oauth_code": sum(_count(f) for f in oauth_flows),
              "public_key": sum(_count(f) for f in public_flows)}
    reviews: list[str] = []
    review_flows: list[Any] = []
    if basic:
        reviews.append(SESS_BASIC.format(n=counts["basic"]))
        review_flows += basic
    if cookie_bad:
        reviews.append(SESS_COOKIE.format(name=_join(sorted(cookie_bad), 3), n=counts["cookie_flags"], m=counts["cookie_samesite"]))
        review_flows += cookie_flows
    if no_exp or long_lived:
        reviews.append(SESS_JWT_AGE.format(n=len(no_exp), h=max_age, m=len(long_lived)))
        review_flows += no_exp + long_lived
    if no_store:
        reviews.append(SESS_NO_STORE.format(n=counts["no_store_missing"]))
        review_flows += no_store
    if third_url:
        reviews.append(SESS_THIRD_PARTY_URL.format(n=counts["third_party_url"], params=_join(third_params, 3),
                                                   hosts=_join(sorted({_host(f) for f in third_url}), 3)))
        review_flows += third_url
    if oauth_flows:
        reviews.append(SESS_OAUTH_CODE.format(n=counts["oauth_code"]))
        review_flows += oauth_flows
    if public_flows:
        reviews.append(SESS_PUBLIC_KEY.format(n=counts["public_key"], params=_join(public_params, 3)))
        review_flows += public_flows
    lines = run.header()
    lines.append(f"집계: URL 토큰 {counts['token_in_url']}건({_join(params_seen, 4)}), 제3자 호스트 URL 토큰 {counts['third_party_url']}건, "
                 f"인가 코드 {counts['oauth_code']}건, 공개 키 {counts['public_key']}건, JWT 무서명 수락 {counts['jwt_alg_none']}건, Basic "
                 f"{counts['basic']}건, 쿠키 속성 누락 {counts['cookie_flags']}건·SameSite 미지정 {counts['cookie_samesite']}건, JWT exp 부재 "
                 f"{counts['jwt_no_exp']}건·{max_age}시간 초과 {counts['jwt_long']}건, no-store 부재 {counts['no_store_missing']}건, Bearer {bearer}건")
    if url_flows or alg_none:
        status = "fail"
        summary = SESS_FAIL_URL.format(n=counts["token_in_url"], params=_join(params_seen, 4)) if url_flows else \
            SESS_FAIL_ALG.format(n=len(alg_none))
        if url_flows and alg_none:
            lines.append("추가 결함: " + SESS_FAIL_ALG.format(n=len(alg_none)))
        shown = url_flows + [f for f in alg_none if f not in url_flows]
    elif reviews:
        status = "review"
        summary = reviews[0]
        lines.extend(f"추가 관찰: {r}" for r in reviews[1:])
        shown = _unique_flows(review_flows)
    elif bearer or any(_get(f, "jwt") for f in run.flows):
        status = "pass"
        summary = SESS_PASS
        shown = [f for f in run.flows if any(k == "authorization" for k, _v in _headers(_get(f, "request")))]
    else:
        status = "review"
        summary = SESS_NO_AUTH.format(id=run.label)
        shown = []
    lines.extend(run.flow_lines(shown))
    return run.result(status, summary, lines, flows=shown, counts=counts, hosts={_host(f) for f in shown})


# --- flow.hosts --------------------------------------------------------------------

_TRACKER_CACHE: dict[str, tuple[int, Any]] = {}


def _load_tracker_list(path: str) -> Any:
    """tracker_list 파일 → TrackerList (mtime 캐시). xraygun.flows.hosts 는 호출 시점에만 가져온다."""
    from ..flows.hosts import TrackerList

    p = Path(path).expanduser()
    mtime = p.stat().st_mtime_ns
    cached = _TRACKER_CACHE.get(str(p))
    if cached is not None and cached[0] == mtime:
        return cached[1]
    tracker = TrackerList.load(p)
    _TRACKER_CACHE[str(p)] = (mtime, tracker)
    return tracker


def _tracker_name(tracker: Any, host: str) -> str | None:
    if tracker is None:
        return None
    fn = getattr(tracker, "match", None)
    if callable(fn):
        return fn(host)
    return host if _match_host(host, _str_list(tracker)) else None


def _declared(host: str, domains: list[str]) -> bool:
    h = _norm_host(host)
    for d in domains:
        d = _norm_host(d).lstrip("*.")
        if d and (h == d or h.endswith("." + d)):
            return True
    return False


@register("flow.hosts", "접속 호스트 분류·추적 도메인 선언·동의 전 접속 (MASTG-TEST-0281)", ("android", "ios"))
@_safe
def flow_hosts(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
    run, err = _prepare(ctx, params)
    if err is not None:
        return err
    assert run is not None
    svc = run.svc
    tracker: Any = None
    tracker_path = params.get("tracker_list")
    if tracker_path:
        try:
            tracker = _load_tracker_list(str(tracker_path))
        except (OSError, ValueError):
            return errored(HOSTS_TRACKER_LIST_ERROR.format(path=tracker_path))
    else:
        fn = getattr(svc, "trackers", None)
        if callable(fn):
            try:
                tracker = fn()
            except Exception:  # noqa: BLE001
                tracker = None
    if params.get("declared_domains") is not None:
        declared = _str_list(params.get("declared_domains"))
    else:
        fn = getattr(svc, "declared_tracking_domains", None)
        value = None
        if callable(fn):
            try:
                value = fn()
            except Exception:  # noqa: BLE001
                value = None
        declared = _str_list(value) if value is not None else []
    classes: dict[str, str] = {}
    for f in run.flows:
        host = _host(f)
        if not host:
            continue
        if run.is_first_party(f):
            classes[host] = "first_party"
        else:
            cls = str(_get(f, "host_class") or "unknown")
            classes.setdefault(host, cls)
            if cls != "unknown" and classes[host] == "unknown":
                classes[host] = cls
    trackers: dict[str, str] = {}
    for host, cls in classes.items():
        name = _tracker_name(tracker, host) if tracker else None
        if name or cls == "tracker":
            trackers[host] = str(name or host)
    undeclared = sorted(h for h in trackers if not _declared(h, declared))
    consent_ts: float | None = None
    marker_param = params.get("consent_marker")
    if marker_param:
        consent_ts = parse_iso(str(marker_param))
    if consent_ts is None and run.session is not None:
        for m in _get(run.session, "markers") or []:
            if str(_get(m, "kind")) == "consent":
                consent_ts = parse_iso(_get(m, "ts"))
                break
    consent_flows = [f for f in run.flows if ("consent_before" in _tags(f)) or
                     (consent_ts is not None and _ts(f) < consent_ts and (classes.get(_host(f)) in THIRD_PARTY_CLASSES or _host(f) in trackers))]
    tally = {"first_party": 0, "third_party_sdk": 0, "unknown": 0, "ip_literal": 0, "tracker": 0, "os_noise": 0}
    for host, cls in classes.items():
        key = "first_party" if cls in FIRST_PARTY_CLASSES else (cls if cls in tally else "unknown")
        tally[key] += 1
    counts = {"hosts": len(classes), **tally, "trackers": len(trackers), "undeclared_trackers": len(undeclared),
              "consent_before": sum(_count(f) for f in consent_flows), "tracker_list": bool(tracker), "declared_domains": len(declared)}
    lines = run.header()
    lines.append(f"호스트 {len(classes)}개: 1차 {tally['first_party']}, 제3자 SDK {tally['third_party_sdk']}, 추적 {tally['tracker']}, "
                 f"미분류 {tally['unknown']}, IP 리터럴 {tally['ip_literal']}" + (f", OS {tally['os_noise']}" if tally["os_noise"] else ""))
    lines.append(f"추적 목록 {'적용' if tracker else '미제공'}, 추적 도메인 접속 {len(trackers)}개, NSPrivacyTrackingDomains 선언 {len(declared)}개")
    inventory = {h: row for h, row in ((_norm_host(r.get("host")), r) for r in _safe_hosts(svc, run.selector))}
    ordered_hosts = sorted(classes, key=lambda h: (classes[h] in FIRST_PARTY_CLASSES, h))
    for host in ordered_hosts[: run.keep]:
        row = inventory.get(host) or {}
        flag = " 추적" + (f"({trackers[host]})" if trackers.get(host) not in (None, host) else "") if host in trackers else ""
        decl = (" 선언됨" if _declared(host, declared) else " 미선언") if host in trackers else ""
        lines.append(f"[호스트] {host} 분류={classes[host]}{flag}{decl} ×{row.get('count', '-')}")
    if len(ordered_hosts) > run.keep:
        lines.append(f"[호스트] 외 {len(ordered_hosts) - run.keep}개 생략 (xraygun flows hosts 로 전체 확인)")
    is_tracking_verdict = ctx.item.id in TRACKING_VERDICT_ITEMS and ctx.target.platform == "ios"
    if is_tracking_verdict and tracker and undeclared:
        status = "fail"
        n = sum(_count(f) for f in run.flows if _host(f) in undeclared)
        summary = HOSTS_FAIL.format(hosts=_join(undeclared, 4), n=n)
        shown = [f for f in run.flows if _host(f) in undeclared]
    elif consent_flows:
        status = "review"
        summary = HOSTS_CONSENT.format(n=counts["consent_before"], hosts=_join(sorted({_host(f) for f in consent_flows}), 4))
        shown = consent_flows
    elif is_tracking_verdict and tracker:
        status = "pass"
        summary = HOSTS_PASS
        shown = [f for f in run.flows if _host(f) in trackers]
    else:
        status = "review"
        summary = HOSTS_REVIEW.format(n=len(classes), a=tally["first_party"], b=tally["third_party_sdk"], c=tally["unknown"],
                                      d=tally["ip_literal"])
        shown = [f for f in run.flows if classes.get(_host(f)) in ("unknown", "ip_literal", "tracker", "third_party_sdk")]
    lines.extend(run.flow_lines(shown))
    return run.result(status, summary, lines, flows=shown, counts=counts, hosts=list(classes))


def _safe_hosts(svc: Any, selector: Any) -> list[dict[str, Any]]:
    fn = getattr(svc, "hosts", None)
    if not callable(fn):
        return []
    try:
        return [r for r in (fn(selector) or []) if isinstance(r, dict)]
    except Exception:  # noqa: BLE001
        return []


# --- flow.update -------------------------------------------------------------------

def _body_keys(message: Any) -> list[str]:
    body = (message or {}).get("body") or {}
    text = str(body.get("preview") or "")
    keys: list[str] = []
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            value = json.loads(text)
        except ValueError:
            value = None
        if value is not None:
            def walk(node: Any, depth: int) -> None:
                if isinstance(node, dict):
                    for k, v in node.items():
                        keys.append(str(k))
                        if depth < 3:
                            walk(v, depth + 1)
                elif isinstance(node, list):
                    for entry in node[:20]:
                        walk(entry, depth + 1)
            walk(value, 0)
        else:
            keys.extend(_JSON_KEY_RX.findall(text))
    elif "=" in text:
        keys.extend(_FORM_KEY_RX.findall(text))
    return list(dict.fromkeys(keys))


@register("flow.update", "버전 확인·강제 업데이트 응답 필드 통신 관측 (MASTG-TEST-0382/0384 네트워크 측)", ("android", "ios"))
@_safe
def flow_update(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
    run, err = _prepare(ctx, params)
    if err is not None:
        return err
    assert run is not None
    try:
        version_rx = _regex(params.get("version_fields"), DEFAULT_VERSION_FIELDS)
        response_rx = _regex(params.get("response_fields"), DEFAULT_RESPONSE_FIELDS)
    except ValueError as e:
        return errored(f"파라미터 오류: {e} → 체크리스트 스펙 확인")
    absent_status = str(params.get("absent_status") or "review")
    if absent_status not in STATUS_ORDER:
        absent_status = "review"
    min_s = _int(params.get("min_session_seconds"), DEFAULT_MIN_SESSION_S, 10, 3600)
    found: list[tuple[Any, list[str], list[str]]] = []
    candidates: list[tuple[Any, list[str], list[str]]] = []
    for f in run.flows:
        request = _get(f, "request") or {}
        if not request:
            continue
        path = str(request.get("path") or "")
        req_fields = [str(k) for k, _v in (request.get("query") or []) if key_matches(version_rx, str(k))]
        req_fields += [k for k in _body_keys(request) if key_matches(version_rx, k) and k not in req_fields]
        resp_fields = [k for k in _body_keys(_get(f, "response")) if key_matches(response_rx, k)]
        lookup = _host(f) == "itunes.apple.com" and path.startswith("/lookup")
        if lookup and not resp_fields:
            resp_fields = ["results.version"]
        on_path = VERSION_PATH_RX.search(path) is not None or CONFIG_PATH_RX.search(path) is not None
        # 확정: version_check 태그, iTunes lookup, 또는 응답 업데이트 필드 + (요청 버전 필드 | 버전·설정 경로). 요청 쪽 버전 필드만으로는
        # 통과시키지 않는다 (분석용 appVersion/build 는 대부분의 API 본문에 실린다, RT-07): 버전·설정 경로 위의 요청 전용 필드는 후보(확인필요)
        if "version_check" in _tags(f) or lookup or (resp_fields and (req_fields or on_path)):
            found.append((f, req_fields, resp_fields))
        elif req_fields and on_path:
            candidates.append((f, req_fields, []))
    seconds = _session_seconds(run.session, run.flows)
    lines = run.header()
    lines.append(f"세션 관측 {seconds}초 (기준 {min_s}초), 버전 확인 요청 {len(found)}건" + (f", 요청 전용 후보 {len(candidates)}건" if candidates else ""))
    if not found and candidates:
        hosts = sorted({_host(f) for f, *_ in candidates})
        fields = list(dict.fromkeys(k for _f, req, _r in candidates for k in req))
        summary = UPDATE_CANDIDATE.format(n=sum(_count(f) for f, *_ in candidates), hosts=_join(hosts, 3), fields=_join(fields, 4))
        shown = [f for f, *_ in candidates]
        details = {str(_get(f, "id")): f"요청 필드 {_join(req, 4)} | 응답 필드 -" for f, req, _r in candidates}
        lines.extend(run.flow_lines(shown, lambda f: details.get(str(_get(f, "id")), "")))
        return run.result("review", summary, lines, flows=shown, counts={"version_checks": 0, "version_candidates": len(candidates),
                                                                       "session_seconds": seconds}, hosts=hosts)
    if found:
        status = "pass"
        hosts = sorted({_host(f) for f, *_ in found})
        fields = list(dict.fromkeys(k for _f, req, _r in found for k in req)) or ["경로"]
        resp = list(dict.fromkeys(k for _f, _q, r in found for k in r)) or ["없음"]
        summary = UPDATE_PASS.format(n=sum(_count(f) for f, *_ in found), hosts=_join(hosts, 3), fields=_join(fields, 4), resp=_join(resp, 4))
        shown = [f for f, *_ in found]
        details = {str(_get(f, "id")): f"요청 필드 {_join(req, 4)} | 응답 필드 {_join(resp_, 4)}" for f, req, resp_ in found}
        lines.extend(run.flow_lines(shown, lambda f: details.get(str(_get(f, "id")), "")))
        return run.result(status, summary, lines, flows=shown, counts={"version_checks": len(found), "version_candidates": len(candidates),
                                                                    "session_seconds": seconds}, hosts=hosts)
    if seconds >= min_s:
        status, summary = absent_status, UPDATE_ABSENT.format(s=seconds)
    else:
        status, summary = "review", UPDATE_WAIT.format(s=seconds, min=min_s)
    return run.result(status, summary, lines, flows=[], counts={"version_checks": 0, "version_candidates": 0, "session_seconds": seconds})


__all__ = ["flow_cleartext", "flow_tls", "flow_pinning", "flow_sensitive", "flow_session", "flow_hosts", "flow_update", "_get_flows",
           "SKIP_DISABLED", "SKIP_WAITING", "ZERO_FLOWS"]
