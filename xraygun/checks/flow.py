"""flow.* 플러그인: 프록시 트래픽 서비스의 플로우를 항목 판정으로 바꾼다 (DESIGN §6.7/§6.8, 호스트 측 점검·기기 플러그인 아님).

- flow.cleartext (NETWORK-03 판정, NETWORK-01/02 증적): 앱 귀속 http:// · ws:// · 비TLS TCP 플로우.
- flow.tls (NETWORK-03): TLS 최소 버전을 낮춘 캡처 세션(tls_floor_lowered)의 클라이언트 구간 협상 버전·취약 암호군.
- flow.pinning (NETWORK-04/05/06): 항목별 ca_trust 단계 세션(REQUIRED_TRUST)의 1차 도메인 복호화·핸드셰이크 실패 행렬.
- flow.sensitive (PRIVACY-04/PRIVACY-09/AUTH-02/RESILIENCE-14 증적): 입력 마커·민감 패턴 전송.
- flow.session (AUTH-02 판정, AUTH-08 로그아웃 재사용 검토): URL 토큰·JWT·Basic·쿠키 속성·캐시 제어.
- flow.hosts (PRIVACY-10 iOS 의 추적 도메인 선언 대조, PRIVACY-07/14 검토, CODE-09 증적): 접속 호스트 분류·추적 도메인 선언·동의 전 접속. 추적 목록에
  있다는 사실은 추적의 증거가 아니므로 미선언 접속도 확인필요이다.
- flow.update (CODE-04): 버전 확인 요청·응답 필드.

공통 전처리(_get_flows): 서비스 없음 → skip, 이 서버 수명의 플로우 수신·점검자 세션 시작과 점검 대상의 저장된 플로우가 모두 없으면 skip(수집
대기, data.waiting), 이후 세션을 선택(session: current|latest|all|unsessioned|cap-…)해 귀속 점수 ≥ min_attribution 인 플로우만 평가한다. 서비스는
ctx.traffic 으로 받는 덕 타이핑 객체이며(FlowService 또는 시험용 가짜), 이 모듈은 표준 라이브러리 전용 모듈 xraygun.flows.model 의 상수만 가져온다.
서버를 켤 때 자동으로 열린 세션은 새 점검 회차가 아니므로 같은 대상의 이전 세션과 함께 평가한다 (_Run.chain). 점검자가 시작한 세션은 그 세션만 본다.
결과 data 키: session, flows, counts, flow_ids, hosts, files (+ 이전 서버 실행의 세션을 근거로 쓴 결과의 carried, flow.pinning 의 pinning_by_session,
보조 근거 pass 의 support_only).

pass 기준: '찾지 못함' 은 관측이 충분할 때만 확정 근거다. min_flows(정수, 기본 20, 1..1000)는 확정 pass 에 필요한 서로 다른 요청의 수이며, 응답이
온 앱 귀속 플로우를 종류·메서드·호스트·경로(쿼리 제외, GraphQL 은 operationName 포함)로 묶어 센다. 같은 주소의 주기 요청은 1종이고, 분류되지 않은
호스트의 요청은 앱이 보냈다는 직접 근거(전면 앱 표본, User-Agent, 소켓 소유자 등)가 있을 때만 센다. 단일 경로만 쓰는 앱은 min_flows 를 낮춰 쓴다. flow.pinning 은 핸드셰이크 실패를 포함한 플로우 기록 수로 센다 (실패 연결에는 경로가 없음).
기준 미만, 응답을 본 적 없는 1차 도메인, 메모리·복원 범위 밖으로 밀려난 플로우가 있는 캡처의 pass 는 보조 근거(base.SUPPORT_KEY)로 낮춘다:
행은 pass, 항목은 다른 확정 근거가 없으면 확인필요. 볼 수 없던 범위(복호화 실패, 절단·바이너리 본문, 귀속 불확실 발견)는 review.
flow.session 은 토큰 전송만 보므로 서버 측 인가를 확정하지 못해 pass 를 내지 않고, flow.tls·flow.update 의 pass 는 항상 보조 근거다
(min_flows 는 문구에만 반영).
"""
from __future__ import annotations

import fnmatch
import functools
import json
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, NamedTuple
from urllib.parse import parse_qsl

from .. import known
from ..flows.model import (ATTRIBUTION_KO, BINARY_NOTE, CA_TRUST_KO, CONFIG_PATH_PATTERN, EVIDENCE_FILE_REF, FORM_KEY_RX, JSON_KEY_RX, KIND_KO, LEGACY_TLS_VERSIONS,
                           PIN_BYPASS_GLOBS, UPDATE_RESPONSE_PATTERN, VERSION_FIELD_PATTERN, VERSION_PATH_PATTERN, WEBSOCKET_SAMPLE_LIMIT, key_matches,
                           PIN_ITEMS, REQUIRED_TRUST, TOKEN_PARAM_PATTERN, TWEAKS, parse_iso)
from ..models import CheckResult, single_line
from .adb import since_line
from .base import SUPPORT_KEY, CheckContext, ensure_judgement, errored, register, skipped

STATUS_ORDER: dict[str, int] = {"fail": 0, "review": 1, "pass": 2}
FIRST_PARTY_CLASSES = ("first_party", "app_static")
THIRD_PARTY_CLASSES = ("third_party_sdk", "tracker")
DEFAULT_KEEP = 30
KEEP_RANGE = (1, 200)
SEEN_LIMIT = 500
FLOW_IDS_LIMIT = 20               # data.flow_ids 의 기본 건수. 증적에 보인 줄(keep)이 더 많으면 그만큼 싣는다: 화면이 줄마다 요청으로 연결한다
DEFAULT_MIN_ATTRIBUTION = 0.6
DEFAULT_MIN_FLOWS = 20            # 확정 pass 에 필요한 서로 다른 요청 수 (min_flows)
MIN_FLOWS_RANGE = (1, 1000)
SESSION_POLICIES = ("current", "latest", "all", "unsessioned")
FILES = [EVIDENCE_FILE_REF]

SKIP_DISABLED = "트래픽 수집 비활성(traffic.enabled: false) → 트래픽 점검 미수행"
SKIP_WAITING = "트래픽 수집 대기 중 → 플로우 수신 후 재평가"
CARRIED_NOTE = " (이전 세션 {ids} 플로우 {how})"
CARRIED_LINE = "이전 세션 근거: {sessions} → 서버 재시작 전에 저장한 플로우를 판정에 사용, 새로 판정하려면 캡처 세션 시작 (xraygun flows session start)"
ZERO_FLOWS = "세션 {id} 귀속 플로우 0건 → 기기 프록시 설정(xraygun proxy status)·프록시 도달성(xraygun proxy probe)·mitmdump 애드온 실행 여부 확인"
UNKNOWN_SESSION = "알 수 없는 캡처 세션: {id} → xraygun flows session status 로 세션 id 확인"
BELOW_NOTE = "귀속 불확실 {n}건 제외"
# 확정 pass 를 막는 캡처 부족 사유 (요약 문장 안에 쉼표로 이어 쓴다)
GAP_FEW = "서로 다른 요청 {n}종(기준 {min}종 미만{skipped})"
GAP_FEW_SKIPPED = ", 앱 귀속 근거 없는 미분류 호스트 요청 {k}종 제외"
GAP_FEW_ASSETS = ", 정적 파일 요청 {k}종 제외"
GAP_NO_ACTION = "인증값을 싣거나 상태를 바꾸는 1차 도메인 요청 관측 0건"
GAP_NO_FIRST = "1차 도메인 응답 관측 0건"
GAP_FAILED = "1차 도메인 {hosts} 핸드셰이크 실패만 관측"
GAP_SILENT = "1차 도메인 {hosts} 응답 없는 연결만 관측"
GAP_MISSING = "메모리·복원 범위 밖 플로우 {n}건"
EXCLUDED_LINE = "다른 앱·OS 귀속 플로우의 {what} {n}건 판정 제외 (호스트 {hosts})"
# 경로 하나로 모든 기능을 부르는 GraphQL 요청의 작업 이름 (서로 다른 요청으로 센다)
OPERATION_RX = re.compile(r"\boperationName\W{1,6}([A-Za-z_]\w{0,79})")

# flow.cleartext
CLEAR_FAIL = "앱 귀속 평문 트래픽 {n}건(http:// {m}건, ws:// {k}건, 비TLS TCP {j}건; 호스트 {hosts}) → 동일 네트워크 공격자가 요청·응답 도청·변조"
CLEAR_LOW = "평문 플로우 {n}건 관측, 귀속 신뢰도 낮음 → OS·타 앱 트래픽 가능성, 호스트별 수동 확인"
CLEAR_ALLOWED = "허용 목록 호스트 평문 {n}건 → 캡티브 포털·OCSP 등 용도 확인"
CLEAR_PASS = "앱 귀속 플로우 {n}건 전부 TLS → 평문 전송 없음"
CLEAR_SUPPORT = "앱 귀속 플로우 {n}건 전부 TLS, {gaps} → 평문 전송 미관측, 주요 기능 수행 후 재평가"
CLEAR_EXCLUDED = "설정으로 판정에서 뺀 평문 {n}건(ws:// {k}건, 비TLS TCP {j}건; 호스트 {hosts}) → 전송 내용·용도 확인"
CLEAR_UNOBSERVED = ("응답이 오간 플로우 0건(TLS 핸드셰이크 실패 {n}건, PKI 배포 요청 {m}건, 응답 없는 연결 {k}건; 세션 {id}) → 기능 수행 트래픽 미확보, "
                    "CA 신뢰 상태·피닝 확인 후 재캡처")
CLEAR_MISSING = "메모리·복원 범위에서 제외된 평문 플로우 {n}건(호스트 {hosts}) → 전송 내용·귀속을 flows/flows.jsonl 기록에서 확인 후 재평가"
CLEAR_PKI_LINE = "PKI 배포 평문 요청 {n}건 판정 제외 (OCSP·CRL·인증서 배포: 설계상 HTTP, 응답은 서명 검증; 호스트 {hosts})"
PKI_CONTENT_TYPES = frozenset({"application/ocsp-request", "application/ocsp-response", "application/pkix-crl", "application/pkix-cert",
                               "application/x-x509-ca-cert", "application/pkcs7-mime", "application/x-pkcs7-certificates"})

# flow.tls
TLS_NOT_LOWERED = ("협상 전부 TLS1.2 이상, 프록시 최소 버전 미하향 → 앱의 TLS1.0/1.1 수락 여부 미확인, mitmdump --set "
                   "tls_version_client_min=TLS1 적용 후 재점검 (xraygun proxy addon-path --phase tls-floor)")
TLS_FAIL = "클라이언트 구간 {versions} 협상 {n}건(호스트 {hosts}; 프록시 최소 버전 {state}, 세션 {id}) → 다운그레이드·복호화 공격 노출"
TLS_SERVER = "서버 구간 TLS {v} 협상 {n}건 → 백엔드 설정 취약, 앱 판정과 분리"
TLS_WEAK = "취약 암호군 협상 {n}건 ({ciphers}) → 레거시 암호군 허용"
# 협상은 양쪽이 지원하는 최고 버전으로 이루어지므로 프록시 하한만 낮춘 관측은 '사용 안 함' 까지만 말하고 '수락 안 함' 은 말하지 못한다
TLS_PASS = ("프록시 최소 버전 하향 상태에서 협상 {n}건 전부 {min} 이상 → 취약 버전 사용 미관측, 앱의 TLS1.0/1.1 수락 여부는 프록시 최대 버전 제한"
            "(mitmdump --set tls_version_client_max=TLS1_1) 시험으로 확정 (세션 {id})")
TLS_LOW = "귀속 불확실 플로우의 {versions} 협상 {n}건(호스트 {hosts}) → 앱 트래픽 여부 확인 후 재평가"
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
# 확정하지 못하는 B 칸: 프록시 CA 신뢰 미입증(대조군 없음), 세션 신뢰 상태와 모순되는 복호화, 귀속 불확실 복호화, 관측 부족(보조 근거)
PIN_B_NO_CONTROL = ("{host} 핸드셰이크 실패 {n}건, 세션 전체 복호화 0건 → 프록시 CA 신뢰 미입증(피닝과 CA 미설치 구분 불가), {record} 로 설치 "
                    "확인을 기록하고 다른 호스트 복호화 확인 후 재평가")
PIN_B_CONTRA = ("{host} 핸드셰이크 실패 {n}건, 같은 세션의 다른 호스트 {others} → ca_trust 기록 불일치 또는 해당 호스트 인증서 검증 우회, "
                "세션 CA 상태 확인 후 재평가")
PIN_B_ACCEPTED = ("{host} 핸드셰이크 실패 {n}건, 같은 호스트의 TLS 협상 성립 {m}건 → 프록시 인증서를 수락한 연결 존재({claim} 확정 불가), 해당 연결의 "
                  "클라이언트·내용 확인 후 재평가")
PIN_B_LOW = "{host} 핸드셰이크 실패 {n}건, 귀속 불확실 {what} {m}건 → 앱 트래픽 여부 확인 후 재평가"
PIN_B_SUPPORT = "{host} 핸드셰이크 실패 {n}건·복호화 0건, {gaps} → {claim} 추정, 근거 보강 후 재평가"
PIN_CLAIM = {"NETWORK-04": "인증서 검증 정상", "NETWORK-05": "사용자 CA 미신뢰", "NETWORK-06": "피닝 적용"}
PIN_GAP_FEW = "플로우 기록 {n}건(기준 {min}건 미만)"
PIN_GAP_STORE_ONLY = "프록시 CA 저장소 확인만 있고 복호화 대조 0건"
PIN_GAP_FOREIGN = "다른 앱·OS 또는 앱 귀속 근거 없는 트래픽만 복호화(앱 귀속 복호화 대조 0건)"
PIN_GAP_EARLY = "프록시 CA 신뢰를 확인하기 전의 핸드셰이크 실패만 관측"
PIN_GAP_USER_CA = "사용자 CA 설치 확인 기록({record}) 없음"
PIN_GAP_ASSUMED = "CA 신뢰 상태 미기록 세션"
PIN_GAP_WEAK = "신뢰 거부 문구 없는 연결 종료 {n}회"
PIN_B_NONE_NEXT = "미신뢰 CA 상태 {host} 핸드셰이크 실패 {n}건, {item} 판정 근거 아님 → ca_trust={next} 상태에서 재점검"
PIN_C = "{host} 복호화 {n}건·실패 {m}건 혼재 → 경로별 피닝 적용 범위 확인"
PIN_D_NONE = "1차 도메인 {host} 플로우·실패 모두 미관측 → 기능 미수행 또는 프록시 미경유 (xraygun proxy status·probe 확인)"
PIN_D_LOW = "1차 도메인 {host} 귀속 신뢰도 낮음 → 세션 재캡처"
PIN_D_BYPASS = "1차 도메인 {host} 복호화 플로우 {n}건이 피닝 우회 스크립트 적용 중 수집 → 판정 보류"
PIN_D_NONHTTP = ("1차 도메인 {host} TLS 협상·비HTTP 플로우 {n}건, HTTP 복호화·핸드셰이크 실패 0건 → 피닝 판정 근거 부족, 해당 기능 HTTP "
                 "요청 수행 후 재평가")
PIN_D_UNREACHABLE = "1차 도메인 {host} 미관측, 프록시 도달 실패 기록(proxy_reachable=false) → xraygun proxy probe 확인 후 재캡처"
PIN_D_STACK = "1차 도메인 {host} 미관측, 다른 호스트 플로우 {n}건 → QUIC/HTTP3 또는 비프록시 스택 사용 가능, mitmproxy WireGuard 모드 또는 MASTG-TECH-0109/0110"
PIN_UNKNOWN = "CA 신뢰 상태 미확인(unknown) → {record} 실행 또는 flows session update --ca-trust 값 직접 지정 후 재평가"
# 기기의 신뢰 저장소를 확인한 결과를 세션에 남기는 명령 (Android 의 xraygun ca check 는 화면 출력만 하고 세션에는 기록하지 않는다)
PIN_RECORD_COMMAND = {"android": "xraygun flows session update --ca-trust auto", "ios": "xraygun ca check --ssh(또는 --db)"}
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
# mitmproxy 의 추정 문구("may indicate that the client does not trust …" 포함)와 handshake_failure 경보는 앱 종료·네트워크 전환·암호군 불일치로도 생긴다:
# 명시적 신뢰 거부(unknown ca 등)가 없으면 같은 호스트에서 PIN_WEAK_MIN 회 이상 반복될 때만 확정 근거로 본다
WEAK_FAILURE_RX = re.compile(r"(?i)disconnected during the handshake|may indicate that the client|may not trust the proxy|handshake failure")
EXPLICIT_FAILURE_RX = re.compile(r"(?i)unknown ca|certificate unknown|bad certificate|certificate verify failed")
PIN_WEAK_MIN = 3
AMBIGUOUS_FAILURE_RX = re.compile(r"(?i)connection closed early")
# 대상 앱이 보냈다는 직접 근거 (attribution.methods): 전면 앱 표본, 앱 이름이 든 User-Agent, 소켓 소유자, WireGuard 앱 선언, 후킹 접속 기록
APP_METHOD_RX = re.compile(r"^(?:foreground$|ua:app$|uid:|wireguard:|hook_connect$)")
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
SENS_PASS = "내용 확인 플로우 {n}건에서 개인정보·자격증명 패턴 미검출(마커 {k}개 미발견) → 설정한 마커·패턴 범위의 전송 노출 없음"
SENS_SUPPORT = "내용 확인 플로우 {n}건에서 개인정보·자격증명 패턴 미검출(마커 {k}개 미발견), {gaps} → 전송 노출 미관측, 마커 값을 입력한 기능 수행 후 재평가"
SENS_UNREAD = "내용 확인 플로우 {n}건에서 마커·패턴 미검출, 내용 미확인 {parts} → 해당 전송의 노출 여부 미확인, 복호화·본문 수집 범위 확보 후 재평가"
SENS_LOW = "귀속 불확실 플로우의 입력 마커 {n}건(호스트 {hosts}) → 앱 전송 여부 확인 후 재평가"
SENS_PART_HOSTS = "호스트 {n}개({hosts})"
SENS_PART_BODIES = "요청 본문 {n}건(스트리밍·절단·바이너리)"
SENS_PART_UNMATCHED = "마커 미대조 플로우 {n}건(마커 설정·변경 이전 수집, 저장값 가림·절단)"
SENS_PART_WS = "WebSocket 연결 {n}건(바이너리·표본 외 메시지)"
SENS_PART_BINARY = "바이너리 추출 검출 {n}건(scan_binary: false 로 제외)"
GAP_PARAM_MARKERS = "파라미터 마커 {n}개는 저장값만 대조"
SENS_NO_MARKERS = ("입력 마커 미설정(traffic.pii_markers), 앱 귀속 플로우 {n}건에서 개인정보·자격증명 패턴 미검출 → 점검자 입력값의 전송 추적 불가, "
                   "마커 설정 후 재평가")

# flow.session
SESS_FAIL_URL = "URL 쿼리에 자격증명·세션 토큰 전달 {n}건({params}) → 접근 로그·리퍼러·프록시 기록으로 토큰 노출"
SESS_FAIL_ALG = "JWT alg=none 또는 서명 없는 토큰 수락 {n}건 → 토큰 위조 가능"
SESS_BASIC = "Authorization: Basic {n}건 → 요청마다 자격증명 전송, 토큰 기반 전환 검토"
SESS_COOKIE = "세션 쿠키 Set-Cookie {name} Secure/HttpOnly 누락 {n}건 / SameSite 미지정 {m}건 → 쿠키 탈취·CSRF 노출 가능성"
SESS_JWT_AGE = "JWT exp 부재 {n}건 또는 수명 {h}시간 초과 {m}건 → 장기 토큰, 서버 측 무효화 수단 확인"
SESS_NO_STORE = "인증 응답에 Cache-Control: no-store 부재 {n}건 → URLCache/HTTP 캐시 디스크 저장 가능"
SESS_OBSERVED = ("토큰 전송 관측(Bearer {n}건, JWT {m}건), 쿼리 토큰·취약 쿠키 속성·만료 없는 JWT 미관측 → 전송 방식만 확인, 서버 측 인가는 "
                 "계정 교차 시험·토큰 제거 요청으로 확정")
SESS_OPEN = "미확인 범위: 서버 측 인가(계정 교차 시험)·인증 강제(토큰 제거 요청) → 캡처 관측만으로 판정 불가, 수동 시험 필요"
# 요약은 메서드·호스트·경로와 플로우 id 만 적고, 쿼리를 포함한 원래 URL 은 증적 줄(SESS_URL_LINE)에 남긴다
SESS_CROSS = ("같은 객체 URL 을 서로 다른 인증값으로 요청해 같은 본문 2xx 응답 {n}건({target}; 플로우 {ids}) → 계정 간 인가 누락 후보, 계정 교차 시험으로 확정 "
              "(공개 자원·같은 계정의 토큰 갱신은 제외)")
SESS_CROSS_OPAQUE = ("같은 객체 URL 을 서로 다른 인증값으로 요청해 같은 본문 2xx 응답 {n}건({target}; 플로우 {ids}) → 계정 간 인가 누락 후보 또는 같은 계정의 토큰 갱신, "
                     "토큰의 계정 확인 후 계정 교차 시험으로 확정 (공개 자원은 제외)")
SESS_NO_CRED = ("인증 요청과 같은 URL·같은 본문의 인증값 없는 2xx 응답 {n}건({target}; 플로우 {ids}) → 인증 검사 누락 후보, 토큰 제거 요청으로 확정 "
                "(공개 자원은 제외)")
SESS_URL_LINE = "인가 누락 후보 URL: {url} (플로우 {ids})"
SESS_NO_AUTH = "인증 토큰 전송 미관측(세션 {id}) → 로그인 기능 수행 후 재평가"
SESS_THIRD_PARTY_URL = "제3자 호스트 URL 쿼리 토큰 {n}건({params}; {hosts}) → SDK 공개 키·추적 매개변수 여부 확인, 1차 세션 토큰 판정 제외"
SESS_OAUTH_CODE = "OAuth 인가 코드 쿼리 전달 {n}건 → 표준 인가 흐름(RFC 6749 §4.1.2), 일회성·PKCE 적용 여부 확인 (세션 토큰 아님)"
SESS_PUBLIC_KEY = "공개 API 키 쿼리 전달 {n}건({params}) → 세션 토큰 아님, 키 사용 제한(패키지·번들·리퍼러·API 범위) 확인"
OAUTH_PATH_RX = re.compile(r"(?i)(?:^|/)(oauth2?|authorize|callback|redirect|openid|oidc|sso|signin-oidc)(?:/|$|\?)")
SESS_LOGOUT_REPLAY = "로그아웃 요청 이후 동일 토큰으로 2xx 응답 {n}건 → 서버 측 세션 무효화 부재 가능성, 재전송 테스트로 확정"
SESS_LOGOUT_CLEAN = "로그아웃 요청 {n}건 이후 동일 토큰 재사용 미관측 → 서버 측 무효화는 재전송 테스트(Repeater)로 확정"
SESS_LOGOUT_NONE = "로그아웃 요청 미관측(logout_paths) → 로그아웃 수행 후 재평가"
SESS_LOGOUT_UNCOMPARED = "로그아웃 요청 {n}건 이후 2xx 응답 {m}건의 토큰 비교 불가({kinds}) → 재사용 여부 미확인, 재전송 테스트(Repeater)로 확정"
SESS_LOGOUT_BARE = ("로그아웃 요청 {n}건 이후 인증값 미식별 2xx 응답 {m}건({hosts}) → 다른 위치의 토큰 재사용 여부 미확인, 요청의 토큰 위치 확인 후 재전송 "
                    "테스트(Repeater)로 확정")
SESS_LOGOUT_NO_TOKEN = "로그아웃 요청 {n}건의 인증값 미식별 → 재사용 여부 미확인, 토큰 위치 확인 후 재전송 테스트(Repeater)로 확정"
DEFAULT_LOGOUT_PATHS = r"logout|signout|sign-out|revoke"
DEFAULT_COOKIE_NAMES = r"sess|sid|token|auth|jwt"
DEFAULT_JWT_MAX_AGE_H = 24
LOGOUT_ITEMS = ("AUTH-08",)
# 사용자 정의 인증 헤더(x-auth-token, x-access-token, x-session-id …)와 본문 토큰 키: auth_fp 는 Authorization·Cookie 만 다루므로 따로 비교한다
AUTH_HEADER_RX = re.compile(r"(?i)auth|token|session|jwt")
AUTH_HEADER_SKIP_RX = re.compile(r"(?i)csrf|xsrf|push|fcm|apns|device|firebase|client|app|api|trace|request|proxy-|www-")
API_KEY_HEADER_RX = re.compile(r"(?i)api[-_]?key")
BODY_TOKEN_RX = re.compile(r"(?i)^(?:refresh|access|session|auth|user|login|id)?[_-]?token$|^session[_-]?(?:id|key)$|^jwt$")
URL_TOKEN_KEYS = frozenset({"session", "sid", "jsessionid", "auth"})      # BODY_TOKEN_RX 외의 URL 세션 토큰 키 (인가 코드·API 키·비밀번호는 세션 토큰 아님)
MIN_RAW_TOKEN = 8                 # 원문 비교에 쓰는 인증값 최소 길이 (짧은 상수값의 우연한 일치 제외)
# 인가 누락 후보(AUTH-02): 객체 식별자가 있는 URL 만 보고 정적·공개 자원은 뺀다
ACCOUNT_SCHEMES = ("bearer", "token", "jwt", "basic")            # 값이 계정을 대표하는 스킴 (Digest·AWS4 등 요청별 서명 제외)
OBJECT_ID_RX = re.compile(r"(?i)^(?!v\d+$)(?:\d+|[a-z]{1,8}[-_]?\d{2,}|(?=[^/]*\d)[a-z0-9_-]{8,64})$")
OBJECT_KEY_RX = re.compile(r"(?:^|[_-])(?:[iI][dD]|no|seq|idx|uuid)$|(?:Id|ID|No|Seq|Idx)$")
NOT_OBJECT_KEY_RX = re.compile(r"(?i)client|device|app|session|request|trace|install")
PERSONAL_PATH_RX = re.compile(r"(?i)/(?:me|my|mypage|account|profile|balance|wallet|order|payment|card|message|inbox|address)(?:e?s)?(?:/|$)")
PUBLIC_PATH_RX = re.compile(r"(?i)(?:^|/)(?:\.well-known|assets?|banners?|bootstrap|brands?|categor(?:y|ies)|common|config|events?|faqs?|goods|"
                            r"health|help|images?|locales?|news|notices?|ping|polic(?:y|ies)|privacy|products?|public|static|status|stores?|terms|updates?|versions?|"
                            r"login|signin|oauth2?|token|auth)(?:/|$)")
STATIC_PATH_RX = re.compile(r"(?i)\.(?:png|jpe?g|gif|webp|svg|ico|css|m?js|map|woff2?|ttf|otf|mp[34]|m3u8|html?|wasm|zip)$")
STATIC_TYPE_RX = re.compile(r"(?i)^(?:image|font|audio|video)/|javascript|text/(?:css|html)|wasm")
ASSET_PATH_RX = re.compile(r"(?i)\.(?:png|jpe?g|gif|webp|avif|svg|ico|css|m?js|map|woff2?|ttf|otf|mp[34]|m3u8|wasm|zip)$")
ASSET_TYPE_RX = re.compile(r"(?i)^(?:image|font|audio|video)/|javascript|text/css|wasm")
MIN_COMPARED_BODY = 32            # 같은 본문 비교에 쓰는 응답 최소 크기 ({"result":"ok"} 류 제외)
CANDIDATE_LIMIT = 3

# flow.hosts
HOSTS_UNDECLARED = "추적 목록의 도메인 {hosts} 접속 {n}건, {state} → 추적 용도의 통신인지 확인 후 앱·SDK 선언 파일의 NSPrivacyTrackingDomains 와 대조"
HOSTS_REVIEW = ("접속 호스트 {n}개 분류(1차 {a}, 제3자 SDK {b}, 미분류 {c}, IP 리터럴 {d}) → 미분류 호스트 소유 확인, 추적 목록 미제공 시 "
                "tracker_list 지정")
HOSTS_CONSENT = "동의 표시 이전 분석·광고 호스트 접속 {n}건({hosts}) → 동의 전 수집 여부 확인"
HOSTS_PASS = "접속 추적 도메인 전부 NSPrivacyTrackingDomains 선언(또는 추적 도메인 접속 없음) → 추적 도메인 선언 누락 없음"
HOSTS_SUPPORT = "관측한 추적 도메인 {n}개 전부 선언(또는 접속 없음), {gaps} → 추적 도메인 선언 누락 미관측, 주요 기능 수행 후 재평가"
HOSTS_LOW = "귀속 불확실 플로우의 {what} {n}건({hosts}) → 앱 트래픽 여부 확인 후 선언과 대조"
HOSTS_UNOBSERVED = "TLS 핸드셰이크 실패 플로우만 {n}건(세션 {id}) → 기능 수행 이후 접속 호스트 미확보, CA 신뢰 상태·피닝 확인 후 재캡처"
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
MAX_JSON_DEPTH = 50               # 본문 키를 모을 때 따라가는 중첩 배열 깊이

_HIT_LABEL_RX = re.compile(r"^\[([^\]]+)\]")
_MARKER_PLACEHOLDER = "<marker:"
_VALUE_PLACEHOLDERS = ("<masked:", _MARKER_PLACEHOLDER)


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


def _kind(flow: Any) -> str:
    return str(_get(flow, "kind") or "")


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


def _answered(flow: Any) -> bool:
    """앱 기능이 실제로 오간 플로우인지: 응답을 받은 HTTP, 메시지가 오간 WebSocket, 데이터가 오간 TCP (핸드셰이크 성립·실패만, 응답 없는 요청은 제외)."""
    if _kind(flow) in ("http", "websocket"):
        return bool(_status_code(flow)) or _int((_get(flow, "websocket") or {}).get("messages"), 0) > 0
    extra = _get(flow, "extra") or {}
    return _kind(flow) == "tcp" and any(_int(extra.get(k), 0) > 0 for k in ("messages", "bytes_client", "bytes_server"))


def _request_key(flow: Any) -> tuple[str, ...]:
    """같은 요청의 반복을 하나로 세는 키: 종류·메서드·호스트·경로(쿼리 제외)와 GraphQL 작업 이름."""
    request = _get(flow, "request") or {}
    path, _sep, query = str(request.get("path") or "").partition("?")
    operation = OPERATION_RX.search(f"{query} {(request.get('body') or {}).get('preview') or ''}") if request else None
    return _kind(flow), str(request.get("method") or ""), _host(flow), path, operation.group(1) if operation else ""


def _static_file(flow: Any) -> bool:
    """이미지·글꼴·CSS·스크립트 등 화면을 그리는 파일의 요청인지. HTML 은 앱의 화면 자체일 수 있으므로 넣지 않는다."""
    path = str((_get(flow, "request") or {}).get("path") or "").partition("?")[0]
    response = _get(flow, "response") or {}
    content_type = str((response.get("body") or {}).get("content_type") or dict(_headers(response)).get("content-type") or "")
    return bool(ASSET_PATH_RX.search(path) or ASSET_TYPE_RX.search(content_type))


def _acts_for_user(flow: Any) -> bool:
    """사용자의 상태로 동작하는 요청인지: 상태를 바꾸는 메서드이거나 인증값·세션 쿠키를 싣는다."""
    request = _get(flow, "request") or {}
    return str(request.get("method") or "").upper() in ("POST", "PUT", "PATCH", "DELETE") \
        or any(k == "cookie" or AUTH_HEADER_RX.search(k) and not AUTH_HEADER_SKIP_RX.search(k) for k, _v in _headers(request))


def _missing_flows(svc: Any, selector: Any, sessions: list[Any]) -> int:
    """판정에 쓸 수 없는 이전 플로우 수: 세션이 받은 기록 수(CaptureSession.flows)와 메모리에 남은 기록 수의 차 (traffic.max_flows 초과, 재시작 때
    최신 기록만 복원). 세션을 고르지 않은 정책은 서비스의 제외 건수(evicted)를 쓴다."""
    try:
        stats = svc.stats(selector) or {}
    except Exception:  # noqa: BLE001
        return 0
    if not sessions:
        return _int(stats.get("evicted"), 0, 0)
    return max(0, sum(_int(_get(s, "flows"), 0, 0) for s in sessions) - _int(stats.get("flows"), 0, 0))


def _join(items: Iterable[str], limit: int = 4) -> str:
    values = [str(i) for i in items if str(i)]
    if not values:
        return "-"
    shown = ", ".join(values[:limit])
    return shown + (f" 외 {len(values) - limit}개" if len(values) > limit else "")


def _session_id(sess: Any) -> str | None:
    value = _get(sess, "id")
    return str(value) if value else None


def _selector(sessions: list[Any]) -> Any:
    """세션 목록의 플로우 선택자: 하나면 id, 여럿이면 id 목록(합집합), 없으면 None."""
    ids = [sid for sid in map(_session_id, sessions) if sid]
    return ids if len(ids) > 1 else next(iter(ids), None)


def _ca_known(sess: Any, column: str) -> bool:
    """신뢰 상태가 column 으로 기록되고 기기 전역 신뢰 변경(TWEAKS)이 없는 세션인지."""
    return str(_get(sess, "ca_trust") or "unknown") == column and not {t.lower() for t in _str_list(_get(sess, "tweaks"))} & {t.lower() for t in TWEAKS}


def _call(svc: Any, name: str, *args: Any, default: Any = ()) -> Any:
    """서비스의 선택 메서드 호출 (없거나 오류이면 default)."""
    fn = getattr(svc, name, None)
    try:
        return fn(*args) if callable(fn) else default
    except Exception:  # noqa: BLE001
        return default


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
        self.min_flows = _int(params.get("min_flows"), DEFAULT_MIN_FLOWS, *MIN_FLOWS_RANGE)
        self.evidence_only = _bool(params.get("evidence_only"), False)
        self.ignore_hosts = _str_list(params.get("ignore_hosts"))
        self.sessions: list[Any] = []          # 평가하는 세션: 선택한 세션과 함께 보는 이전 세션 (최근 순)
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
        self.use_session(*(self.chain(sess) if policy in SESSION_POLICIES else [sess]))
        return None

    def chain(self, sess: Any) -> list[Any]:
        """세션과 함께 평가할 이전 세션 (최근 순). 서버가 자동으로 연 세션이 이전 세션의 판정 근거를 지우지 않게 한다 (FlowService.carried_sessions)."""
        return [sess, *(_call(self.svc, "carried_sessions", _session_id(sess)) or ())]

    def use_session(self, sess: Any, *carried: Any) -> None:
        self.sessions = [sess, *carried]
        self.session = sess
        self.selector = _selector(self.sessions)
        self.label = _join(filter(None, map(_session_id, self.sessions)), 3) if self.selector else "없음"

    def snapshot(self, selector: Any, *, include_os_noise: bool | None = None) -> tuple[list[Any], list[Any]]:
        """선택자의 (귀속 플로우, 임계값 미만 포함 전체) — 서비스 호출 1회 후 점수로 나눈다 (ignore_hosts 제외)."""
        noise = self.include_os_noise if include_os_noise is None else include_os_noise
        everything = self.svc.snapshot_for(session=selector, min_score=0.0, include_os_noise=noise)
        if selector is None:                       # session: all 도 다른 앱·기기의 세션은 보지 않는다
            foreign = {_session_id(s) for s in _call(self.svc, "sessions")} - {_session_id(s) for s in self.target_sessions()}
            everything = [f for f in everything if _get(f, "session") not in foreign] if foreign else everything
        if self.ignore_hosts:
            everything = [f for f in everything if not _match_host(_host(f), self.ignore_hosts)]
        everything = sorted(everything, key=_ts)
        attributed = [f for f in everything if _score(f) >= self.min_score
                      and (self.include_os_noise or str(_get(f, "host_class") or "") != "os_noise")]
        return attributed, everything

    def load(self) -> None:
        """선택 세션의 플로우: 귀속 플로우(self.flows)와 임계값 미만 포함 전체(self.all_flows), ignore_hosts 제외. 여러 세션을 함께 보면 플로우를 받은
        세션만 남긴다 (재시작 직후의 빈 자동 세션은 판정 근거가 아님)."""
        self.flows, self.all_flows = self.snapshot(self.selector)
        if len(self.sessions) > 1:
            held = {_get(f, "session") for f in self.all_flows}
            self.use_session(*([s for s in self.sessions if _session_id(s) in held or _int(_get(s, "flows"), 0)] or self.sessions[:1]))

    def target_sessions(self) -> list[Any]:
        """점검 대상의 세션 목록 (다른 플랫폼·앱·기기의 세션 제외)."""
        own = _call(self.svc, "target_sessions", default=None)
        return list(_call(self.svc, "sessions") if own is None else own)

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

    def from_app(self, flow: Any) -> bool:
        """귀속 플로우가 대상 앱의 것이라는 근거가 있는지. 분류되지 않은 호스트는 세션 안에서 왔다는 사실만으로는 브라우저나 다른 앱의 통신과 구분되지
        않으므로, 앱이 보냈다는 직접 근거(APP_METHOD_RX)가 있어야 한다."""
        if self.is_first_party(flow) or _level(flow) in ("exact", "strong") or str(_get(flow, "host_class") or "unknown") not in ("unknown", "ip_literal"):
            return True
        return any(APP_METHOD_RX.match(str(m)) for m in (_get(flow, "attribution") or {}).get("methods") or [])

    @property
    def doubtful(self) -> list[Any]:
        """귀속 미달 플로우 중 대상 앱의 것일 수 있는 플로우. 다른 앱이 전면이던 시각 등으로 제외(excluded)된 플로우는 1차 도메인이나 앱의 정적 분석에서
        나온 호스트(app_static)일 때만 남긴다: 대상 앱도 뒤에서 통신하므로 전면 앱만으로는 그런 호스트의 소유자를 정하지 못한다."""
        return [f for f in self.below if _level(f) != "excluded" or self.is_first_party(f) or str(_get(f, "host_class") or "") in FIRST_PARTY_CLASSES]

    def excluded_line(self, what: str, flows: Iterable[Any]) -> list[str]:
        """doubtful 에서 뺀 플로우의 발견을 증적 한 줄로만 남긴다 (판정에는 쓰지 않음)."""
        doubtful = {str(_get(f, "id")) for f in self.doubtful}
        dropped = [f for f in flows if str(_get(f, "id")) not in doubtful]
        return [EXCLUDED_LINE.format(what=what, n=sum(_count(f) for f in dropped), hosts=_join(sorted({_host(f) for f in dropped})))] if dropped else []

    def capture_gaps(self, observed: list[Any]) -> list[str]:
        """'찾지 못함' 을 확정 근거로 쓰지 못하는 사유 (빈 목록이면 충분한 관측). observed 는 판정에 쓴 플로우이며 응답이 온 것만 센다.
        기록 수가 아니라 서로 다른 요청의 수로 센다: 유휴 앱의 주기 요청은 플로우가 계속 늘어도 관측 범위를 넓히지 않는다. 앱의 것이라는 근거가
        없는 요청(from_app)과 정적 파일(이미지·글꼴·CSS·스크립트)도 앱의 기능을 관측한 범위에 넣지 않는다. 요청의 수가 충분해도 인증값을 싣거나
        상태를 바꾸는 1차 도메인 요청이 하나도 없으면 로그인 전 화면만 본 것이다."""
        gaps: list[str] = []
        answered = [f for f in observed if _answered(f)]
        distinct = len({_request_key(f) for f in answered if self.from_app(f) and not _static_file(f)})
        if distinct < self.min_flows:
            skipped = len({_request_key(f) for f in answered if not self.from_app(f)})
            assets = len({_request_key(f) for f in answered if self.from_app(f) and _static_file(f)})
            gaps.append(GAP_FEW.format(n=distinct, min=self.min_flows, skipped=(GAP_FEW_SKIPPED.format(k=skipped) if skipped else "")
                                       + (GAP_FEW_ASSETS.format(k=assets) if assets else "")))
        unseen: dict[str, set[str]] = {}                       # 응답을 본 적 없는 1차 도메인 → 관측된 종류
        seen = {_host(f) for f in answered}
        for f in self.flows:
            if self.is_first_party(f) and _host(f) not in seen:
                unseen.setdefault(_host(f), set()).add(_kind(f))
        failed = sorted(h for h, kinds in unseen.items() if kinds == {"tls_failed"})
        silent = sorted(set(unseen) - set(failed))
        if failed:
            gaps.append(GAP_FAILED.format(hosts=_join(failed, 3)))
        if silent:
            gaps.append(GAP_SILENT.format(hosts=_join(silent, 3)))
        if not unseen and not any(self.is_first_party(f) for f in answered):
            gaps.append(GAP_NO_FIRST)
        elif not unseen and not any(self.is_first_party(f) and _acts_for_user(f) for f in answered):
            gaps.append(GAP_NO_ACTION)
        missing = _missing_flows(self.svc, self.selector, self.sessions)
        if missing:
            gaps.append(GAP_MISSING.format(n=missing))
        return gaps

    def missing_cleartext(self) -> dict[str, int]:
        """메모리에는 없고 호스트 인벤토리에만 남은 평문 플로우 {호스트: 건수} (OS·PKI·ignore_hosts 호스트 제외)."""
        if not _missing_flows(self.svc, self.selector, self.sessions):
            return {}
        from ..flows.hosts import is_pki_host

        held: dict[str, int] = {}
        for f in self.all_flows:
            if _is_cleartext(f, True, True):
                held[_host(f)] = held.get(_host(f), 0) + 1
        out: dict[str, int] = {}
        for row in _safe_hosts(self.svc, self.selector):
            host = _norm_host(row.get("host"))
            lost = _int(row.get("cleartext"), 0, 0) - held.get(host, 0)
            if lost > 0 and str(row.get("class") or "") != "os_noise" and not is_pki_host(host) and not _match_host(host, self.ignore_hosts):
                out[host] = lost
        return out

    # ---------------------------------------------------------------- 증적·결과
    def header(self) -> list[str]:
        names = _join((str(_session_id(s) or "없음") + (f" (CA {CA_TRUST_KO.get(str(trust), str(trust))})" if (trust := _get(s, "ca_trust")) else "")
                       for s in self.sessions), 3) if self.sessions else self.label
        below = len(self.below)
        line = (f"{since_line(self.ctx.state)} | 세션 {names} | 귀속 플로우 {len(self.flows)}건"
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
               counts: dict[str, Any] | None = None, hosts: Iterable[str] = (), extra: dict[str, Any] | None = None,
               support: bool = False) -> CheckResult:
        """support: 보조 근거 pass (base.supported 와 같은 표시). pass 가 아닌 결과에는 남기지 않는다."""
        judgement = {"fail": "취약 동작 관측", "review": "증적 수동 확인", "pass": "관측 범위 내 이상 없음"}.get(status, "증적 수동 확인")
        text = ensure_judgement(summary, judgement)
        if self.evidence_only and status != "review":
            status = "review"
        files_line = f"증적 파일: {', '.join(FILES)}"
        lines = list(evidence)
        earlier = set(_call(self.svc, "earlier_sessions"))
        carried = [s for s in self.sessions if _session_id(s) in earlier]
        if carried:
            ids = [str(_session_id(s)) for s in carried]
            text += "" if all(sid in text for sid in ids) else CARRIED_NOTE.format(ids=_join(ids, 2), how="포함" if len(ids) < len(self.sessions) else "기준")
            lines.insert(1, CARRIED_LINE.format(sessions=_join((
                f"{sid} ({_get(s, 'name') or '이름 없음'}, 플로우 {_int(_get(s, 'flows'), 0)}건, 종료 {_get(s, 'ended') or '-'})" for sid, s in zip(ids, carried)), 5)))
        if files_line not in lines:
            lines.append(files_line)
        evaluated = flows if flows is not None else self.flows
        ordered = sorted(evaluated, key=_ts, reverse=True)
        data: dict[str, Any] = {
            "session": _session_id(self.session),
            "flows": len(self.flows),
            "counts": dict(counts or {}),
            "flow_ids": [str(_get(f, "id")) for f in ordered[:max(FLOW_IDS_LIMIT, self.keep)]],
            "hosts": sorted({h for h in hosts if h}),
            "files": list(FILES),
        }
        if carried:
            data["carried"] = ids
        if extra:
            data.update(extra)
        if support and status == "pass":
            data[SUPPORT_KEY] = True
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
    """공통 전처리: 서비스 없음 → skip, 플로우 수신·점검자 세션·점검 대상의 저장된 플로우가 모두 없으면 skip (B12/B26)."""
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
    if not received and not operator and not _service_flag(svc, "restored_any"):
        return None, skipped(SKIP_WAITING, waiting=True)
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
    low = [(f, k) for f in run.doubtful if (k := _is_cleartext(f, include_ws, include_tcp)) and not _is_pki_flow(f)]
    excluded = [(f, k) for f in run.flows + run.doubtful if (k := _is_cleartext(f, True, True)) and not _is_cleartext(f, include_ws, include_tcp)
                and not _is_pki_flow(f)]
    observed = [f for f in run.flows if _answered(f) and not _is_pki_flow(f)]      # 응답이 오간 플로우 (PKI 요청은 TLS 가 아님)
    missing = {} if real else run.missing_cleartext()
    by_kind = {"http": 0, "ws": 0, "tcp": 0}
    for f, k in real:
        by_kind[k] += _count(f)
    counts = {"cleartext": sum(_count(f) for f, _ in real), "http": by_kind["http"], "ws": by_kind["ws"], "tcp": by_kind["tcp"],
              "allowed": sum(_count(f) for f, _ in allowed), "below_threshold": sum(_count(f) for f, _ in low),
              "pki": sum(_count(f) for f, _ in pki), "tls": sum(_count(f) for f in run.flows if not _is_cleartext(f, True, True))}
    hosts = sorted({_host(f) for f, _ in real})
    support = False
    lines = run.header()
    if pki:
        lines.append(CLEAR_PKI_LINE.format(n=counts["pki"], hosts=_join(sorted({_host(f) for f, _ in pki}), 4)))
    lines.extend(run.excluded_line("평문", [f for f in run.below if _is_cleartext(f, True, True) and not _is_pki_flow(f)]))
    shown = [f for f, _ in real] + [f for f, _ in allowed] + [f for f, _ in low] + [f for f, _ in excluded] + [f for f, _ in pki]
    if real:
        status = "fail"
        summary = CLEAR_FAIL.format(n=counts["cleartext"], m=by_kind["http"], k=by_kind["ws"], j=by_kind["tcp"], hosts=_join(hosts))
    elif allowed:
        status = "review"
        summary = CLEAR_ALLOWED.format(n=counts["allowed"])
    elif low:
        status = "review"
        summary = CLEAR_LOW.format(n=counts["below_threshold"])
    elif excluded:
        status = "review"
        summary = CLEAR_EXCLUDED.format(n=sum(_count(f) for f, _ in excluded), k=sum(_count(f) for f, k in excluded if k == "ws"),
                                        j=sum(_count(f) for f, k in excluded if k == "tcp"), hosts=_join(sorted({_host(f) for f, _ in excluded})))
    elif missing:
        status = "review"
        summary = CLEAR_MISSING.format(n=sum(missing.values()), hosts=_join(sorted(missing)))
    elif not observed:
        status = "review"
        n = sum(_count(f) for f in run.flows if _kind(f) == "tls_failed")
        summary = CLEAR_UNOBSERVED.format(n=n, m=counts["pki"], k=sum(_count(f) for f in run.flows) - n - counts["pki"], id=run.label)
    else:
        status = "pass"
        gaps = run.capture_gaps(observed)
        support = bool(gaps)
        n = sum(_count(f) for f in observed)
        summary = CLEAR_SUPPORT.format(n=n, gaps=", ".join(gaps)) if gaps else CLEAR_PASS.format(n=n)
    lines.append(f"집계: 평문 {counts['cleartext']}건 (http {by_kind['http']}, ws {by_kind['ws']}, TCP {by_kind['tcp']}), 허용 목록 "
                 f"{counts['allowed']}건, 귀속 미달 평문 {counts['below_threshold']}건, TLS {counts['tls']}건")
    lines.extend(run.flow_lines(shown or run.flows))
    return run.result(status, summary, lines, flows=shown or run.flows, counts=counts,
                      hosts=hosts or {_host(f) for f, _ in allowed + low + excluded} | set(missing), support=support)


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
    sess = svc.select_session(tls_floor_lowered=True) if require_lowered and not policy.startswith("cap-") else None
    if sess is not None:
        run.use_session(*(s for s in run.chain(sess) if _get(s, "tls_floor_lowered")))
    else:
        err = run.select(policy)
        if err is not None:
            return err
    run.load()
    zero = run.zero_flows()
    if zero is not None:
        return zero
    lowered = any(_get(s, "tls_floor_lowered") for s in run.sessions)
    client_legacy = [f for f in run.flows if str((_get(f, "client") or {}).get("tls_version") or "") in legacy]
    weak = [f for f in run.flows if weak_rx.search(str((_get(f, "client") or {}).get("cipher") or "")) and
            str((_get(f, "client") or {}).get("cipher") or "").lower() != "cipher"]
    versioned = [f for f in run.flows if (_get(f, "client") or {}).get("tls_version") and _kind(f) != "tls_failed"]      # 성립한 협상만
    below_legacy = [f for f in run.below if str((_get(f, "client") or {}).get("tls_version") or "") in legacy]
    low = [f for f in run.doubtful if str((_get(f, "client") or {}).get("tls_version") or "") in legacy]
    # 서버 구간은 현재 세션 기준으로 따로 본다 (앱 판정과 분리)
    current = svc.select_session("current")
    server_scope, _all = run.snapshot(_selector(run.chain(current)) if current is not None else "unsessioned")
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
    lines += run.excluded_line("레거시 TLS 협상", below_legacy)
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
    elif low:
        status = "review"
        summary = TLS_LOW.format(versions=_versions_label((_get(f, "client") or {}).get("tls_version") for f in low),
                                 n=sum(_count(f) for f in low), hosts=_join(sorted({_host(f) for f in low})))
    elif not versioned:
        status = "review"
        summary = TLS_NO_INFO.format(id=run.label)
    else:
        status = "pass"                   # 보조 근거: 사용 미관측 (수락 여부 미확인)
        summary = TLS_PASS.format(n=counts["negotiated"], min=min_version.replace("TLSv", "TLS"), id=run.label)
        gaps = run.capture_gaps(versioned)
        if gaps:
            lines.append(f"관측 부족: {', '.join(gaps)} → 주요 기능 수행 후 재평가")

    def detail(f: Any) -> str:
        client = _get(f, "client") or {}
        server = _get(f, "server") or {}
        return (f"client={client.get('tls_version') or '-'} cipher={client.get('cipher') or '-'} alpn={client.get('alpn') or '-'}"
                f" | server={server.get('tls_version') or '-'}")

    shown = client_legacy + [f for f in weak if f not in client_legacy] or low or versioned
    lines.extend(run.flow_lines(shown, detail))
    return run.result(status, summary, lines, flows=shown, counts=counts, hosts=hosts or {_host(f) for f in shown}, support=True)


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
        self.accepted: list[Any] = []       # other 중 프록시 인증서로 TLS 가 성립한 연결 (우회·신뢰 변경 중 수집 제외)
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
        bypassed = any(_bypass_match(n, catalogue) for n in _str_list(_get(f, "bypass_active")))
        if kind in ("http", "websocket") and "decrypted" in tags:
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
            if _is_accepted(f) and not (bypassed or tweaked):
                obs.accepted.append(f)
    for pattern in run.first_party:                       # 지정했으나 관측되지 않은 1차 도메인(글롭 포함)도 D 칸으로 남긴다
        label = _norm_host(pattern) if "*" not in pattern else str(pattern).strip().lower()
        if label in hosts:
            continue
        if "*" in pattern and any(_match_host(h, [pattern]) for h in hosts):
            continue
        hosts[label] = _HostObs(label)
    return hosts, third


class _PinEnv(NamedTuple):
    """B 칸(핸드셰이크 실패만 관측)을 확정하는 데 필요한 세션 단위 근거."""

    others: int                       # 1차 도메인 외 귀속 플로우 수
    proxy_reachable: Any
    trusted_since: float | None       # 같은 세션의 첫 앱 귀속 복호화 시각: 이 앱이 프록시 CA 를 실제로 신뢰한다는 대조군 (없으면 None)
    foreign: bool                     # 다른 앱·OS·귀속 불확실 플로우의 복호화만 존재 (브라우저·PC 도구는 신뢰 저장소가 달라 대조군이 아님)
    ca_checked: bool                  # 이 열의 신뢰 상태를 기기 저장소에서 확인한 기록 (Android --ca-trust auto, iOS ca check --ssh·--db 의 ca_hash·ca_fingerprint)
    record: str                       # 그 기록을 남기는 명령 (플랫폼별)
    contradiction: list[Any]          # none·user 열과 모순되는 복호화·TLS 수락 플로우 (1차 도메인 외)
    gaps: list[str]                   # 세션 전체의 관측 부족 사유
    operator_patterns: bool           # pin_failure_patterns 지정: 점검자가 원인 문구를 확정했으므로 약한 문구 규칙을 쓰지 않는다


def _is_decrypted(flow: Any) -> bool:
    return _kind(flow) in ("http", "websocket") and "decrypted" in _tags(flow)


def _is_accepted(flow: Any) -> bool:
    """클라이언트가 프록시 인증서를 받아들여 TLS 가 성립한 비HTTP 관측: tls_ok, 프록시가 TLS 를 종단한 TCP (TLS 통과·비TLS TCP 제외)."""
    return _kind(flow) == "tls_ok" or (_kind(flow) == "tcp" and bool((_get(flow, "client") or {}).get("tls"))
                                       and not (_get(flow, "extra") or {}).get("payload_tls"))


def _accept_ko(flows: list[Any]) -> str:
    """관측 종류 이름: 복호화, TLS 협상 성립, 둘 다."""
    decrypted = sum(1 for f in flows if _is_decrypted(f))
    return "복호화" if decrypted == len(flows) else ("복호화·TLS 협상 성립" if decrypted else "TLS 협상 성립")


def _confirm_failure(item: str, column: str, obs: _HostObs, env: _PinEnv, values: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    """항목 자신의 열에서 핸드셰이크 실패만 관측한 1차 도메인: 확정 pass·보조 근거 pass·review 를 가른다."""
    low = [f for f in obs.low if _is_decrypted(f) or _is_accepted(f)]
    if low:
        values.update(m=sum(_count(f) for f in low), what=_accept_ko(low))
        return "review", PIN_B_LOW, values
    if obs.accepted:
        values.update(m=sum(_count(f) for f in obs.accepted), claim=PIN_CLAIM[item])
        return "review", PIN_B_ACCEPTED, values
    if env.contradiction:
        n = sum(_count(f) for f in env.contradiction)
        values["others"] = f"{_join(sorted({_host(f) for f in env.contradiction}), 3)} {_accept_ko(env.contradiction)} {n}건"
        return "review", PIN_B_CONTRA, values
    if column == "system" and not (env.trusted_since is not None or env.foreign or env.ca_checked):
        return "review", PIN_B_NO_CONTROL, values
    gaps = list(env.gaps)
    # CA 를 설치하기 전의 실패는 피닝이 없는 앱에서도 생긴다: 신뢰가 확인된 뒤에도 실패한 연결만 근거로 센다
    failed = obs.failed
    if column == "system" and env.trusted_since is None:
        gaps.append(PIN_GAP_FOREIGN if env.foreign else PIN_GAP_STORE_ONLY)
    elif column == "system":
        failed = [f for f in obs.failed if max(_ts(f), float(_get(f, "ts_end") or 0.0)) >= env.trusted_since]
    if column == "user" and not env.ca_checked:
        gaps.append(PIN_GAP_USER_CA.format(record=env.record))
    elif column == "user":
        failed = [f for f in obs.failed if not (_get(f, "extra") or {}).get("before_ca_check")]
    if not failed:
        gaps.append(PIN_GAP_EARLY)
    msgs = [str((_get(f, "error") or {}).get("msg") or "") for f in failed]
    if msgs and not env.operator_patterns and all(WEAK_FAILURE_RX.search(m) and not EXPLICIT_FAILURE_RX.search(m) for m in msgs):
        repeated = sum(_count(f) for f in failed)
        if repeated < PIN_WEAK_MIN:
            gaps.append(PIN_GAP_WEAK.format(n=repeated))
    if gaps:
        values.update(gaps=", ".join(gaps), claim=PIN_CLAIM[item], support=True)
        return "pass", PIN_B_SUPPORT, values
    return "pass", {"system": PIN_B_SYSTEM, "user": PIN_B_USER_05, "none": PIN_B_NONE_04}[column], values


def _cell(item: str, column: str, obs: _HostObs, env: _PinEnv) -> tuple[str, str, dict[str, Any]] | None:
    """§6.7 행렬 칸: (status, 문장 틀, 틀 값) 또는 None(이 열이 항목을 판정하지 않음). 같은 틀의 호스트는 요약에서 합친다."""
    if (column, item) not in DECIDING:
        return None
    values: dict[str, Any] = {"host": obs.host, "n": obs.n_dec, "m": obs.n_fail, "item": item, "record": env.record}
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
        if ITEM_FOR_TRUST[column] == item:
            return _confirm_failure(item, column, obs, env, values)
        if column == "user":
            return "review", PIN_B_USER_06, values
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
    if env.proxy_reachable is False:
        return "review", PIN_D_UNREACHABLE, values
    if env.others:
        values["n"] = env.others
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


def _pin_env(run: _Run, column: str, sess: Any, flows: list[Any], all_flows: list[Any], catalogue: dict[str, list[str]]) -> _PinEnv:
    tweaked = bool({str(t).lower() for t in _str_list(_get(sess, "tweaks"))} & {t.lower() for t in TWEAKS})
    accepted = [] if tweaked else [f for f in all_flows if (_is_decrypted(f) or _is_accepted(f))
                                   and not any(_bypass_match(n, catalogue) for n in _str_list(_get(f, "bypass_active")))]
    attributed = {str(_get(f, "id")) for f in flows}
    decrypted = [f for f in accepted if _is_decrypted(f)]
    # Android 는 앱마다 신뢰하는 저장소가 달라(브라우저는 사용자 저장소의 CA 도 신뢰) 앱의 것이라는 근거가 필요하고, iOS 의 신뢰 설정은 기기 전체에 하나다
    control = [_ts(f) for f in decrypted if str(_get(f, "id")) in attributed and (run.ctx.target.platform == "ios" or run.from_app(f))]
    # 미설치 상태의 복호화·TLS 수락은 앱 귀속 플로우와 OS 통신 모두 모순이고, 사용자 저장소 상태에서는 OS·브라우저의 신뢰가 정상이라 앱 귀속만 모순이다
    contradiction = [f for f in accepted if column in ("none", "user") and not run.is_first_party(f)
                     and (str(_get(f, "id")) in attributed or (column == "none" and str(_get(f, "host_class") or "") == "os_noise"))]
    gaps = [PIN_GAP_FEW.format(n=len(flows), min=run.min_flows)] if len(flows) < run.min_flows else []
    missing = _missing_flows(run.svc, _session_id(sess), [sess])
    if missing:
        gaps.append(GAP_MISSING.format(n=missing))
    trust = str(_get(sess, "ca_trust") or "unknown")
    if column != "system" and trust == "unknown":
        gaps.append(PIN_GAP_ASSUMED)
    return _PinEnv(others=sum(1 for f in flows if not run.is_first_party(f)), proxy_reachable=_get(sess, "proxy_reachable"),
                   trusted_since=min(control, default=None), foreign=bool(decrypted) and not control,
                   ca_checked=trust == column and bool(_get(sess, "ca_hash") or _get(sess, "ca_fingerprint")),
                   record=_record_command(run.ctx), contradiction=contradiction, gaps=gaps,
                   operator_patterns=bool(_str_list(run.params.get("pin_failure_patterns"))))


def _record_command(ctx: CheckContext) -> str:
    return PIN_RECORD_COMMAND.get(ctx.target.platform, PIN_RECORD_COMMAND["android"])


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
    env = _pin_env(run, column, sess, flows, all_flows, catalogue)
    cells: dict[str, tuple[str, str, dict[str, Any]]] = {}
    for host, obs in sorted(observed.items()):
        cell = _cell(item, column, obs, env)
        if cell is not None:
            cells[host] = cell
    return cells, observed, flows, third, mismatched


def _deciding_session(run: _Run, item: str, column: str, sess: Any, fail_rx: list[re.Pattern[str]], catalogue: dict[str, list[str]]) -> Any:
    """요구 단계의 세션 가운데 판정에 쓸 세션. 자동 세션에 신뢰 상태를 기록했으면 같은 상태의 이전 세션도 본다: 복호화(fail)를 관측한 최근 세션,
    없으면 플로우가 있는 최근 세션. 신뢰 상태는 세션마다 다를 수 있으므로 플로우를 합치지 않고 세션 하나로 판정한다."""
    chain = [s for s in run.chain(sess) if s is sess or _ca_known(s, column)] if sess is not None else []
    if len(chain) < 2:
        return sess
    results = [(s, *_evaluate_session(run, item, column, s, fail_rx, catalogue)) for s in chain]
    decrypted = [s for s, cells, *_rest in results if any(cell[0] == "fail" for cell in cells.values())]
    held = [s for s, _cells, _observed, flows, *_rest in results if flows]
    return next(iter(decrypted + held), sess)


def _aggregate_cells(cells: dict[str, tuple[str, str, dict[str, Any]]]) -> tuple[str, str]:
    """호스트별 칸 → (fail > review > pass 집계 상태, 요약). 최악 상태에서 가장 많은 호스트가 속한 틀로 호스트·건수를 합친다.
    pass 안에서는 보조 근거 칸을 먼저 인용한다 (확정 문구가 근거 부족 호스트를 가리지 않게)."""
    status = _worst(c[0] for c in cells.values())
    support = status == "pass" and any(c[2].get("support") for c in cells.values())
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for st, template, values in cells.values():
        if st == status and (not support or values.get("support")):
            groups.setdefault((template, str(values.get("gaps") or ""), str(values.get("what") or "")), []).append(values)
    if not groups:
        return status, ""
    (template, *_same), members = max(groups.items(), key=lambda kv: (len(kv[1]), sum(int(v.get("n") or 0) for v in kv[1])))
    merged = dict(members[0])
    merged["host"] = _join(sorted(v["host"] for v in members), 3)
    for key in ("n", "m"):
        merged[key] = sum(int(v.get(key) or 0) for v in members)
    return status, template.format(**merged)


def _pinning_by_session(run: _Run, fail_rx: list[re.Pattern[str]], catalogue: dict[str, list[str]]) -> tuple[dict[str, dict[str, str]],
                                                                                                                  dict[str, str]]:
    """세션별(ca_trust 가 알려진 세션, 기기 전역 신뢰 변경 세션 제외) 1차 도메인 결과: 각 세션 열이 판정하는 항목 기준.
    보조 근거 칸은 review 로 남긴다: 리포트의 피닝 평가 행이 이 값만 보고 '피닝 적용' 결론을 쓴다."""
    by_session: dict[str, dict[str, str]] = {}
    trust: dict[str, str] = {}
    for sess in run.target_sessions():
        column = str(_get(sess, "ca_trust") or "unknown")
        sid = _session_id(sess)
        if column not in ITEM_FOR_TRUST or not sid or not _ca_known(sess, column):
            continue
        cells, _obs, _flows, _third, _mismatched = _evaluate_session(run, ITEM_FOR_TRUST[column], column, sess, fail_rx, catalogue)
        by_session[sid] = {host: "review" if cell[2].get("support") else cell[0] for host, cell in cells.items()}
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
        sess = _deciding_session(run, item, column, svc.select_session(ca_trust=column, exclude_tweaks=TWEAKS), fail_rx, catalogue)

    if sess is None:
        # 요구 단계 세션이 없을 때: 낮은 신뢰 단계 세션의 복호화는 상위 항목에도 성립 (파생 결함)
        if trust_param == "auto":
            for lower in LOWER_TRUST[required]:
                lsess = _deciding_session(run, ITEM_FOR_TRUST[lower], lower, svc.select_session(ca_trust=lower, exclude_tweaks=TWEAKS), fail_rx, catalogue)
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
                    return run.result("review", PIN_UNKNOWN.format(record=_record_command(ctx)) + f" (세션 {run.label})", run.header(), flows=[],
                                      extra=extra)
            required_ko = CA_TRUST_KO.get(column, column)
            return run.result("review", PIN_NO_SESSION.format(required_ko=required_ko, required=column), [since_line(ctx.state)],
                              flows=[], extra=extra)

    run.use_session(sess)
    unknown_note: list[str] = []
    if column == "unknown" or str(_get(sess, "ca_trust") or "unknown") == "unknown":
        if require_known:
            run.load()
            return run.result("review", PIN_UNKNOWN.format(record=_record_command(ctx)) + f" (세션 {run.label})", run.header(), flows=[], extra=extra)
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
    return run.result(status, summary + f" (세션 {run.label})", lines, flows=shown, counts=counts, hosts=list(cells), extra=extra,
                      support=any(cell[2].get("support") for cell in cells.values()))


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
    """사용자 정의 패턴 재검사 대상 (위치, 저장 텍스트: traffic.mask_mode 가 off 면 원문)."""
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


def _marker_names(markers: list[str]) -> str:
    """증적의 `marker:2` 가 무슨 값인지 (` (1 이메일, 2 비밀번호)`)."""
    labels = {v.value: v.label for v in known.values()}
    named = [f"{k} {labels[m]}" for k, m in enumerate(markers, 1) if m in labels]
    return f" ({_join(named, 12)})" if named else ""


def _marker_value(marker: str, markers: list[str]) -> str:
    """플로우 줄에 적는 마커 (`marker:2 604817`). 번호만으로는 무슨 값을 보냈는지 알 수 없다."""
    m = re.match(r"marker:(\d+)", marker)
    return f"{marker} {_cut(markers[int(m[1]) - 1], 80)}" if m and 0 < int(m[1]) <= len(markers) else marker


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


def _body_unread(flow: Any) -> bool:
    """요청 본문이 있었지만 내용을 끝까지 보지 못했는지: 스트리밍, 상한 절단, 텍스트 미수집, 바이너리. 바이너리 본문은 앞부분의 출력 가능 구간만
    추출해 대조하므로(압축·암호화·짧은 한글 값은 보이지 않음) 검출이 있으면 근거가 되지만 미검출은 '없음' 의 근거가 아니다."""
    body = (_get(flow, "request") or {}).get("body") or {}
    if body.get("streamed") or body.get("truncated"):
        return True
    return bool(_int(body.get("size"), 0, 0)) and str(body.get("encoding") or "") in ("", "base64")


def _websocket_unread(flow: Any, matched: bool) -> bool:
    """앱이 보낸 WebSocket 메시지 중 대조하지 못한 것이 있는지: 바이너리 프레임, 잘린 메시지, 표본에 담기지 않은 메시지.
    실시간 수집은 메시지 전체를 대조한 뒤 표본만 최근 WEBSOCKET_SAMPLE_LIMIT 개로 줄이므로, 지금 마커로 수집된(matched) 플로우의 표본이 가득 찬
    경우는 모두 대조된 것으로 본다. matched 가 아니면 저장된 표본의 텍스트가 전부다."""
    ws = _get(flow, "websocket") or {}
    samples = ws.get("samples") or []
    sent = [(str(s.get("text") or ""), _int(s.get("size"), 0, 0)) for s in samples if s.get("from_client")]
    if ws.get("unread") or any(text.startswith("<binary ") for text, _size in sent):
        return True
    if not matched and any(size > len(text.encode("utf-8", "replace")) for text, size in sent):
        return True
    live = str((_get(flow, "source") or {}).get("kind") or "live") == "live"
    return _int(ws.get("messages"), 0, 0) > len(samples) and not (matched and live and len(samples) >= WEBSOCKET_SAMPLE_LIMIT)


def _stored_text(run: _Run, flow: Any, side: str) -> tuple[str, bool]:
    """저장된 본문 전체 → (텍스트, 전체인지). 미리보기보다 긴 본문은 본문 파일에서 읽고, 파일이 없으면 미리보기만 돌려준다."""
    body = (_get(flow, side) or {}).get("body") or {}
    preview = str(body.get("preview") or "")
    if str(body.get("encoding") or "") == "base64":
        return "", True                                          # 바이너리는 _body_unread 가 따로 센다
    if not body.get("file") and len(preview.encode("utf-8", "replace")) >= _int(body.get("size"), 0, 0):
        return preview, True
    try:
        full = (_get(run.svc.get(str(_get(flow, "id")), body="full"), side) or {}).get("body") or {}
    except Exception:  # noqa: BLE001
        full = {}
    text = str(full.get("text") or "")
    if text and text != preview:
        return text, True
    return preview, len(preview.encode("utf-8", "replace")) >= _int(body.get("size"), 0, 0)      # 본문 파일이 없으면 서비스가 미리보기를 돌려준다


def _same_numbers(past: str, markers: list[str]) -> bool:
    """past 목록으로 붙인 마커 번호가 지금 목록에서도 같은 값을 뜻하는지: 그 뒤로 끝에 더하기만 한 목록이면 그대로이다."""
    from ..flows.masking import marker_set_id

    return any(marker_set_id(markers[:k]) == past for k in range(1, len(markers) + 1))


def _rescan(run: _Run, flow: Any, markers: list[str], scan_responses: bool) -> tuple[list[tuple[str, str]], bool]:
    """지금 마커로 대조하지 않고 수집·복원된 플로우를 저장값에서 다시 대조 → ([(위치, 라벨)], 요청 쪽을 전부 대조했는지)."""
    from ..flows.masking import rescan_markers

    request_text, whole = _stored_text(run, flow, "request")
    response_text = _stored_text(run, flow, "response")[0] if scan_responses else None
    found, raw = rescan_markers(flow, markers, request_text=request_text, response_text=response_text)
    return found, whole and raw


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
    config_markers = _str_list(_get(config, "pii_markers"))
    extra_markers = [m for m in _str_list(markers_param) if m not in config_markers] if markers_param else []

    from ..flows.masking import marker_set_id

    marker_set = marker_set_id(config_markers)

    def scanned(f: Any) -> bool:                                    # 지금 마커 목록으로 수집 때 대조한 플로우 (다시 대조할 필요 없음)
        return not marker_set or not _get(f, "request") or (_get(f, "extra") or {}).get("marker_set") == marker_set

    late_url: set[str] = set()                                        # 저장된 URL 원문에서 뒤늦게 찾은 설정 마커 (플로우 id)
    renewed: set[str] = set()                                         # 마커 번호를 지금 목록으로 다시 붙인 플로우 (등록한 값을 지우면 뒤의 번호가 바뀐다)
    added = [v for v in known.values() if v.source == known.REGISTERED]
    hashed = any(known.typed(v.label) for v in added)
    unmatched: list[Any] = []                                         # 수집 때 대조하지 않았고 저장값으로도 전부 대조하지 못한 플로우
    dropped_binary = 0
    hit_flows: list[tuple[Any, list[str], list[str], bool]] = []      # (flow, hits, markers, binary_only)
    for f in run.flows:
        hits = [str(h) for h in (_get(f, "sensitive_hits") or [])]
        if not scan_responses:
            hits = [h for h in hits if "응답" not in _hit_location(h)]
        if not scan_binary:
            dropped_binary += sum(1 for h in hits if BINARY_NOTE in h)
            hits = [h for h in hits if BINARY_NOTE not in h]
        markers = [str(m) for m in (_get(f, "markers") or [])]
        past = (_get(f, "extra") or {}).get("marker_set")
        if past is not None and (added or past != marker_set) and _get(f, "request") if markers else not scanned(f):          # 마커 설정 이전에 수집·복원된 플로우: 저장값을 수집 때와 같은 규칙으로 대조. 점검 중에 등록한 값은 지웠다 다시 넣으면 번호가 바뀐다
            found, whole = _rescan(run, f, config_markers, scan_responses)
            why = "지금 목록으로 다시 대조" if markers else "수집 시점 마커 대조 기록 없음"
            if markers and (whole or not _same_numbers(past, config_markers)):
                markers, hits = [], [h for h in hits if not h.startswith("[마커 ")]
                renewed.add(str(_get(f, "id")))
            before = set(markers)
            for where, label in found:
                if label in before:
                    continue
                markers.append(label)
                hits.append(f"[마커 {label}] {where}: 저장 원문 일치({why})")
                if where == "URL":
                    late_url.add(str(_get(f, "id")))
            if not whole and (not markers or str(_get(f, "id")) in renewed):
                unmatched.append(f)
        if hashed:
            for where, text in _flow_texts(f, scan_responses):          # 등록한 비밀번호를 해시로 바꿔 보낸 자리
                hits += [f"[{m.desc}] {where}: {_cut(text[m.start:m.end], 160)}" for m in known.find(text) if m.hashed]
        if custom:
            for where, text in _flow_texts(f, scan_responses):
                for rx, desc in custom:
                    if rx.search(text):
                        hits.append(f"[{desc}] {where}: {_cut(text, 160)}")
        if extra_markers and _get(f, "request"):
            for where, label in _rescan(run, f, extra_markers, scan_responses)[0]:
                markers.append(label.replace("marker:", "marker:param", 1))
                hits.append(f"[마커 {label.replace('marker:', 'param', 1)}] {where}: 입력 마커 일치(저장 텍스트)")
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
        in_url = (bool(str(_get(f, "id")) not in renewed and (_get(f, "extra") or {}).get("url_markers"))          # 저장값이 원문이면 자리표시자가 없으므로 수집 때 남긴 라벨로 판정
                  or _MARKER_PLACEHOLDER in str(request.get("path") or "") or _MARKER_PLACEHOLDER in str(request.get("url") or "")
                  or str(_get(f, "id")) in late_url)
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
    readable = [f for f in run.flows if _kind(f) in ("http", "websocket") and _get(f, "request")]      # 내용이 보인 플로우
    read_hosts = {_host(f) for f in readable}
    unread_hosts = sorted({_host(f) for f in run.flows if _host(f)} - read_hosts)      # 핸드셰이크 실패·TLS 협상·TCP 만 관측
    unread_bodies = [f for f in readable if _body_unread(f)]
    unread_ws = [f for f in readable if _websocket_unread(f, scanned(f))]
    low = [f for f in run.doubtful if _get(f, "markers") or (not scanned(f) and _rescan(run, f, config_markers, scan_responses)[0])]
    parts = ([SENS_PART_HOSTS.format(n=len(unread_hosts), hosts=_join(unread_hosts, 3))] if unread_hosts else []) + \
        ([SENS_PART_BODIES.format(n=len(unread_bodies))] if unread_bodies else []) + \
        ([SENS_PART_WS.format(n=len(unread_ws))] if unread_ws else []) + \
        ([SENS_PART_UNMATCHED.format(n=len(unmatched))] if unmatched else []) + \
        ([SENS_PART_BINARY.format(n=dropped_binary)] if dropped_binary else [])
    counts["readable"] = sum(_count(f) for f in readable)
    support = False
    lines = run.header() + run.excluded_line("입력 마커", [f for f in run.below if _get(f, "markers")])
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
    elif low:
        status = "review"
        summary = SENS_LOW.format(n=sum(_count(f) for f in low), hosts=_join(sorted({_host(f) for f in low})))
        shown = low
    elif parts or not readable:
        status = "review"
        summary = SENS_UNREAD.format(n=counts["readable"], parts="·".join(parts) or "플로우 전부")
        shown = [f for f in run.flows if _host(f) in unread_hosts] + _unique_flows(unread_bodies + unread_ws + unmatched)
    else:
        status = "pass"
        gaps = run.capture_gaps(readable) + ([GAP_PARAM_MARKERS.format(n=len(extra_markers))] if extra_markers else [])
        support = bool(gaps)
        summary = SENS_SUPPORT.format(n=counts["readable"], k=marker_count, gaps=", ".join(gaps)) if gaps else \
            SENS_PASS.format(n=counts["readable"], k=marker_count)
        shown = []
    hits_by_id = {str(_get(f, "id")): (hits, markers) for f, hits, markers, _b in hit_flows}
    values = config_markers if str(_get(config, "mask_mode") or "off") == "off" else []

    def detail(f: Any) -> str:
        hits, markers = hits_by_id.get(str(_get(f, "id")), ([], []))
        parts = []
        if markers:
            parts.append("마커 " + ", ".join(_marker_value(m, values) for m in markers[:3]))
        if hits:
            parts.append(_cut(hits[0], 140))
        party = "1차" if run.is_first_party(f) else "제3자"
        return f"{party} | " + " | ".join(parts) if parts else party

    lines.append(f"집계: 검출 플로우 {len(hit_flows)}건 (1차 {first}, 제3자 {third}), 마커 일치 {len(marker_flows)}건, URL·평문 마커 "
                 f"{len(url_or_clear)}건, 바이너리 추출 {binary_count}건, 설정 마커 {marker_count}개{_marker_names(config_markers) if marker_flows else ''}")
    lines.extend(run.flow_lines(shown, detail))
    return run.result(status, summary, lines, flows=shown, counts=counts, hosts={_host(f) for f in shown}, support=support)


# --- flow.session ----------------------------------------------------------------

def _headers(message: Any) -> list[tuple[str, str]]:
    """헤더 (소문자 이름, 값) 목록. HTTP/2 의사 헤더(:authority·:path 등, HAR 은 목록에 함께 남긴다)는 URL 의 일부이므로 뺀다."""
    out: list[tuple[str, str]] = []
    for pair in (message or {}).get("headers") or []:
        try:
            name = str(pair[0]).strip().lower()
            if not name.startswith(":") and name != "authority":
                out.append((name, str(pair[1])))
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


class _Cred(NamedTuple):
    """요청에 실린 인증값 하나. raw 는 저장값이 원문일 때만, fp·key 는 auth_fp 지문과 그 키 식별자 (다른 서버 실행의 지문은 key 가 다르다)."""

    label: str
    raw: str | None
    fp: str | None = None
    key: str | None = None


def _raw_token(value: Any) -> str | None:
    text = str(value or "").strip()
    return text if len(text) >= MIN_RAW_TOKEN and not any(p in text for p in _VALUE_PLACEHOLDERS) else None


def _body_tokens(request: Any) -> list[_Cred]:
    """요청 본문(JSON·폼)의 토큰 키. 값이 가려졌거나 미리보기에서 잘렸으면 raw 없음."""
    body = (request or {}).get("body") or {}
    text = str(body.get("preview") or "")
    values: dict[str, str | None] = {k: None for k in _body_keys(request) if BODY_TOKEN_RX.search(k)}
    if not values:
        return []
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        doc = None
    if isinstance(doc, dict):
        stack: list[Any] = [doc]
        while stack:
            node = stack.pop()
            for k, v in node.items() if isinstance(node, dict) else enumerate(node):
                if isinstance(v, (dict, list)):
                    stack.append(v)
                elif k in values and isinstance(v, str):
                    values[k] = _raw_token(v)
    elif doc is None and "=" in text:
        for k, v in parse_qsl(text):
            if k in values:
                values[k] = _raw_token(v)
    return [_Cred(f"본문 {k}", v) for k, v in values.items()]


def _credentials(flow: Any, cookie_rx: re.Pattern[str]) -> list[_Cred]:
    """요청의 인증값 목록: Authorization, 세션 쿠키, 사용자 정의 인증 헤더, 본문·URL 쿼리 토큰 (API 키는 세션 인증값이 아니므로 제외)."""
    request = _get(flow, "request") or {}
    fp, key = (str(request.get(k)) if request.get(k) else None for k in ("auth_fp", "auth_fp_key"))
    headers = _headers(request)
    has_auth = any(k == "authorization" for k, _v in headers)
    out: list[_Cred] = []
    for name, value in headers:
        if name == "authorization":
            _scheme, sep, rest = value.partition(" ")
            out.append(_Cred("Authorization", _raw_token(rest if sep else value), fp, key))
        elif name == "cookie":
            pairs = [p.strip().partition("=") for p in value.split(";")]
            named = [_Cred(f"Cookie {k}", _raw_token(v)) for k, _eq, v in pairs if v and cookie_rx.search(k)]
            out.extend(named)
            if not has_auth and (not named or not all(c.raw for c in named)):      # 쿠키 전체 지문: 같으면 재사용, 달라도 세션 쿠키가 바뀐 근거는 아님
                out.append(_Cred("Cookie", None, fp))
        elif AUTH_HEADER_RX.search(name) and not AUTH_HEADER_SKIP_RX.search(name):
            out.append(_Cred(name, _raw_token(value)))
    out.extend(_body_tokens(request))
    public = {str(k).lower() for k in ((_get(flow, "extra") or {}).get("public_key_params") or [])}
    for pair in request.get("query") or []:
        name = str(pair[0]) if isinstance(pair, (list, tuple)) and len(pair) >= 2 else ""
        if (BODY_TOKEN_RX.search(name) or name.lower() in URL_TOKEN_KEYS) and name.lower() not in public:
            out.append(_Cred(f"URL {name}", _raw_token(pair[1])))
    if fp and not out:
        out.append(_Cred("Authorization", None, fp, key))
    return out


def _compare_tokens(known: list[_Cred], later: list[_Cred]) -> tuple[str, list[str]]:
    """로그아웃 전 인증값(known)과 이후 요청(later) 비교 → ('same'|'unknown'|'different', 비교하지 못한 위치).
    일치는 원문 또는 지문이 같을 때, 불일치는 같은 위치의 원문이 모두 있거나 같은 키의 지문일 때만 인정한다."""
    raws, fps = {c.raw for c in known if c.raw}, {c.fp for c in known if c.fp}
    if any((c.raw and c.raw in raws) or (c.fp and c.fp in fps) for c in later):
        return "same", []
    unknown: list[str] = []
    for c in later:
        same_place = [k for k in known if k.label == c.label]
        if any(not (c.raw and k.raw) and not (c.fp and k.fp and c.key and c.key == k.key) for k in same_place) and c.label not in unknown:
            unknown.append(c.label)
    places = {k.label for k in known}
    if not any(c.label in places for c in later) and not (all(c.raw for c in later) and all(k.raw for k in known)):
        unknown = list(dict.fromkeys(c.label for c in later))              # 토큰 위치가 달라졌고 원문도 없음: 비교한 값이 없다
    return ("unknown", unknown) if unknown else ("different", [])


def _classify_url_tokens(flow: Any, request: dict[str, Any], keys: list[str], header_keys: list[str]) -> tuple[list[str], list[str], list[str]]:
    """URL 토큰 키 분류 → (세션 토큰·자격증명 누출 키, OAuth 인가 코드 키, 공개 API 키) (SEM-07).

    인가 코드(code)는 인가·콜백 경로이거나 state 가 동반되거나 Location 등 헤더 URL 에 든 경우 표준 인가 응답(RFC 6749 §4.1.2)의 일회성 값으로
    본다. 공개 키는 수집 시점의 값 형식(AIza…, pk.…)으로 서비스가 flow.extra.public_key_params 에 남긴 키 이름이다."""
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


def _public_resource(flow: Any) -> bool:
    """누구에게나 같은 내용을 주는 자원으로 보이는지: 공개·정적 경로, 정적 콘텐츠 형식, Cache-Control: public."""
    request, response = _get(flow, "request") or {}, _get(flow, "response") or {}
    path = str(request.get("path") or "/").partition("?")[0]
    headers = dict(_headers(response))
    content_type = str((response.get("body") or {}).get("content_type") or headers.get("content-type") or "")
    return bool(STATIC_PATH_RX.search(path) or PUBLIC_PATH_RX.search(path) or STATIC_TYPE_RX.search(content_type)
                or "public" in headers.get("cache-control", "").lower())


def _logout_mode(ctx: CheckContext, run: _Run, logout_rx: re.Pattern[str], cookie_rx: re.Pattern[str]) -> CheckResult:
    """로그아웃 요청의 인증값(위치별로 없으면 직전에 쓰인 값)을 이후 2xx 요청과 비교한다. 비교하지 못한 요청과 인증값을 알아보지 못한 비공개 요청을
    '재사용 미관측' 으로 세지 않는다."""
    logouts: list[Any] = []
    replays: list[Any] = []
    uncompared: list[Any] = []
    bare: list[Any] = []                                      # 인증값을 알아보지 못한 비공개 2xx (URL·헤더의 다른 위치에 토큰이 있을 수 있음)
    kinds: list[str] = []
    known: list[_Cred] = []
    recent: dict[str, list[_Cred]] = {}
    for f in sorted(run.flows, key=_ts):
        request = _get(f, "request") or {}
        if not request or str(_get(f, "host_class") or "") in THIRD_PARTY_CLASSES:
            continue
        creds = _credentials(f, cookie_rx)
        if logout_rx.search(str(request.get("path") or "")):
            logouts.append(f)
            own = {c.label for c in creds}
            known += creds + [c for label, prior in recent.items() if label not in own for c in prior]
            continue
        status = _status_code(f)
        if known and creds and status is not None and 200 <= status < 300:
            verdict, places = _compare_tokens(known, creds)
            if verdict == "same":
                replays.append(f)
            elif verdict == "unknown":
                uncompared.append(f)
                kinds += [p for p in places if p not in kinds]
        elif known and status is not None and 200 <= status < 300 and not _public_resource(f):
            bare.append(f)
        for label in {c.label for c in creds}:
            recent[label] = [c for c in creds if c.label == label]
    counts = {"logout": len(logouts), "replay": sum(_count(f) for f in replays)}
    lines = run.header()
    lines.append(f"로그아웃 요청 {len(logouts)}건, 동일 토큰 재사용 2xx {counts['replay']}건, 비교 불가 2xx {sum(_count(f) for f in uncompared)}건"
                 + (f" ({_join(kinds)})" if kinds else "") + f", 인증값 미식별 2xx {sum(_count(f) for f in bare)}건 (토큰 원문·지문 비교, 공개 자원 제외)")
    if replays:
        summary = SESS_LOGOUT_REPLAY.format(n=counts["replay"])
        shown = logouts + replays
    elif uncompared:
        summary = SESS_LOGOUT_UNCOMPARED.format(n=len(logouts), m=sum(_count(f) for f in uncompared), kinds=_join(kinds))
        shown = logouts + uncompared
    elif bare:
        summary = SESS_LOGOUT_BARE.format(n=len(logouts), m=sum(_count(f) for f in bare), hosts=_join(sorted({_host(f) for f in bare}), 3))
        shown = logouts + bare
    elif logouts and not known:
        summary = SESS_LOGOUT_NO_TOKEN.format(n=len(logouts))
        shown = logouts
    elif logouts:
        summary = SESS_LOGOUT_CLEAN.format(n=len(logouts))
        shown = logouts
    else:
        summary = SESS_LOGOUT_NONE
        shown = []
    lines.extend(run.flow_lines(shown))
    return run.result("review", summary, lines, flows=shown, counts=counts, hosts={_host(f) for f in shown})


def _object_url(flow: Any) -> tuple[str, bool] | None:
    """인가 누락 후보로 볼 GET URL → (비교 키, 객체 식별자 포함 여부). 정적·공개 자원, 가려진 URL, 제3자 호스트는 None."""
    request = _get(flow, "request") or {}
    path = str(request.get("path") or "/").partition("?")[0]
    url = str(request.get("url") or "")
    if (str(request.get("method") or "").upper() != "GET" or not url or any(p in url for p in _VALUE_PLACEHOLDERS)
            or str(_get(flow, "host_class") or "") in THIRD_PARTY_CLASSES + ("os_noise",) or _public_resource(flow)):
        return None
    has_id = any(OBJECT_ID_RX.match(part) for part in path.split("/") if part)
    for pair in request.get("query") or []:
        name, value = (str(pair[0]), str(pair[1])) if isinstance(pair, (list, tuple)) and len(pair) >= 2 else ("", "")
        has_id = has_id or bool(OBJECT_KEY_RX.search(name) and not NOT_OBJECT_KEY_RX.search(name) and re.search(r"\d", value))
    return (url, has_id) if has_id or PERSONAL_PATH_RX.search(path) else None


def _account_credential(flow: Any) -> tuple[_Cred, str | None] | None:
    """계정을 대표하는 Authorization 값과 JWT sub (요청별 서명 스킴·값 없음은 None)."""
    request = _get(flow, "request") or {}
    value = next((v for k, v in _headers(request) if k == "authorization"), "")
    scheme, sep, rest = value.strip().partition(" ")
    if not value or (sep and scheme.lower() not in ACCOUNT_SCHEMES):
        return None
    fp, key = (str(request.get(k)) if request.get(k) else None for k in ("auth_fp", "auth_fp_key"))
    subject = None
    for entry in _get(flow, "jwt") or []:
        if str(_get(entry, "where") or "") != "authorization":
            continue
        try:
            claims = json.loads(str(_get(entry, "claims_text") or ""))
        except (ValueError, RecursionError):
            continue
        sub = claims.get("sub") if isinstance(claims, dict) else None
        if sub not in (None, "") and not any(p in str(sub) for p in _VALUE_PLACEHOLDERS):
            subject = str(sub)
    return _Cred("Authorization", _raw_token(rest if sep else value), fp, key), subject


def _other_account(a: tuple[_Cred, str | None], b: tuple[_Cred, str | None]) -> bool:
    """두 인증값이 다르다고 말할 수 있는지. JWT sub 가 같으면 같은 계정의 토큰 갱신으로 본다."""
    if a[1] and a[1] == b[1]:
        return False
    if a[0].raw and b[0].raw:
        return a[0].raw != b[0].raw
    return bool(a[0].fp and b[0].fp and a[0].key and a[0].key == b[0].key and a[0].fp != b[0].fp)


def _carries_credential(flow: Any, cookie_rx: re.Pattern[str]) -> bool:
    """요청에 인증값으로 볼 수 있는 것이 하나라도 있는지 (API 키·쿠키·URL 토큰 포함: '인증값 없음' 은 모두 없을 때만)."""
    request = _get(flow, "request") or {}
    return bool(_credentials(flow, cookie_rx) or any(k == "cookie" or API_KEY_HEADER_RX.search(k) or AUTH_HEADER_RX.search(k) for k, _v in _headers(request))
                or _get(flow, "jwt") or "token_in_url" in _tags(flow) or (_get(flow, "extra") or {}).get("url_secret_params")
                or any(re.search(TOKEN_PARAM_PATTERN, str(pair[0])) for pair in request.get("query") or [] if pair))


def _authorization_candidates(run: _Run, cookie_rx: re.Pattern[str]) -> tuple[list[str], list[str], list[Any]]:
    """캡처 안에서 이미 보이는 인가 누락 후보(추가 요청 없음): 같은 URL·같은 본문의 2xx 가 (1) 서로 다른 인증값, (2) 인증값 없이 관측된 경우.
    서버가 공개로 제공하는 자원일 수 있으므로 결함이 아니라 시험 대상 플로우로만 알린다. → (요약 문장, 원래 URL 증적 줄, 플로우)"""
    groups: dict[tuple[str, str], list[Any]] = {}
    objects: dict[str, bool] = {}
    for f in run.flows:
        body = (_get(f, "response") or {}).get("body") or {}
        status, digest, size = _status_code(f), body.get("sha256"), _int(body.get("size"), 0, 0)
        target = _object_url(f) if status is not None and 200 <= status < 300 and digest and size >= MIN_COMPARED_BODY else None
        if target is not None:
            objects[target[0]] = target[1]
            groups.setdefault((target[0], str(digest)), []).append(f)
    texts: list[str] = []
    urls: list[str] = []
    flows: list[Any] = []
    for (url, _digest), members in groups.items():
        if len(texts) >= CANDIDATE_LIMIT or len(members) < 2:
            continue
        distinct: dict[Any, tuple[Any, tuple[_Cred, str | None]]] = {}         # 같은 인증값의 반복 요청은 한 번만 비교 (주기 요청 다수)
        for f in members:
            cred = _account_credential(f)
            if cred is not None:
                distinct.setdefault(cred, (f, cred))
        accounts = list(distinct.values())[:SEEN_LIMIT]
        pairs = [((f, g), bool(a[1] and b[1])) for i, (f, a) in enumerate(accounts) for g, b in accounts[i + 1:] if _other_account(a, b)]
        first, compared = max(pairs, key=lambda pair: pair[1]) if pairs else (None, False)      # JWT sub 로 다른 계정임이 확인된 쌍 우선
        open_flows = [f for f in members if not _carries_credential(f, cookie_rx)]
        cross = SESS_CROSS if compared else SESS_CROSS_OPAQUE
        for template, hit in ((cross, list(first) if first and objects[url] else []),
                              (SESS_NO_CRED, open_flows if open_flows and any(_credentials(f, cookie_rx) for f in members) else [])):
            if hit:
                request = _get(hit[0], "request") or {}
                target = f"{request.get('method')} {_host(hit[0])}{_cut(str(request.get('path') or '/').partition('?')[0], 120)}"
                ids = _join([str(_get(f, "id")) for f in hit])
                texts.append(template.format(n=sum(_count(f) for f in hit), target=target, ids=ids))
                urls.append(SESS_URL_LINE.format(url=url, ids=ids))
                flows += hit if template is cross else hit + [f for f in members if _credentials(f, cookie_rx)][:1]
    return texts, urls, _unique_flows(flows)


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
        return _logout_mode(ctx, run, logout_rx, cookie_rx)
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
        url_secrets = [str(k) for k in ((_get(f, "extra") or {}).get("url_secret_params") or [])]     # 저장값이 원문이어도 남는 비밀값 쿼리 키
        keys = [str(k) for k, v in (request.get("query") or [])
                if token_rx.search(str(k)) and (str(k) in url_secrets or str(v).startswith(_VALUE_PLACEHOLDERS))]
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
    candidates, candidate_urls, candidate_flows = _authorization_candidates(run, cookie_rx)
    counts["authz_candidates"] = len(candidates)
    reviews: list[str] = list(candidates)
    review_flows: list[Any] = list(candidate_flows)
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
    lines.extend(candidate_urls)
    if url_flows or alg_none:
        status = "fail"
        summary = SESS_FAIL_URL.format(n=counts["token_in_url"], params=_join(params_seen, 4)) if url_flows else \
            SESS_FAIL_ALG.format(n=len(alg_none))
        if url_flows and alg_none:
            lines.append("추가 결함: " + SESS_FAIL_ALG.format(n=len(alg_none)))
        lines.extend(f"추가 관찰: {text}" for text in candidates)
        shown = _unique_flows(url_flows + alg_none + candidate_flows)
    elif reviews:
        status = "review"
        summary = reviews[0]
        lines.extend(f"추가 관찰: {r}" for r in reviews[1:])
        shown = _unique_flows(review_flows)
    elif bearer or any(_get(f, "jwt") for f in run.flows):
        status = "review"                 # 토큰을 보냈다는 사실만으로 서버가 계정·권한을 검사한다고 말할 수 없다
        summary = SESS_OBSERVED.format(n=bearer, m=sum(1 for f in run.flows if _get(f, "jwt")))
        shown = [f for f in run.flows if any(k == "authorization" for k, _v in _headers(_get(f, "request")))]
    else:
        status = "review"
        summary = SESS_NO_AUTH.format(id=run.label)
        shown = []
    lines.append(SESS_OPEN)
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
    unread = False                                       # 앱의 선언 파일을 읽은 결과가 없으면 미선언으로 적지 않는다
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
        unread = value is None and ctx.target.platform == "ios"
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
    marks = {} if consent_ts is not None else {                                # 세션별 첫 동의 마커 (이전 세션의 동의는 그 세션의 플로우에만 적용)
        _session_id(s): next((parse_iso(_get(m, "ts")) for m in _get(s, "markers") or [] if str(_get(m, "kind")) == "consent"), None) for s in run.sessions}
    consent_flows = [f for f in run.flows if ("consent_before" in _tags(f)) or
                     ((limit := consent_ts if consent_ts is not None else marks.get(_get(f, "session"))) is not None and _ts(f) < limit
                      and (classes.get(_host(f)) in THIRD_PARTY_CLASSES or _host(f) in trackers))]
    tally = {"first_party": 0, "third_party_sdk": 0, "unknown": 0, "ip_literal": 0, "tracker": 0, "os_noise": 0}
    for host, cls in classes.items():
        key = "first_party" if cls in FIRST_PARTY_CLASSES else (cls if cls in tally else "unknown")
        tally[key] += 1
    counts = {"hosts": len(classes), **tally, "trackers": len(trackers), "undeclared_trackers": len(undeclared),
              "consent_before": sum(_count(f) for f in consent_flows), "tracker_list": bool(tracker), "declared_domains": len(declared)}
    lines = run.header()
    lines.append(f"호스트 {len(classes)}개: 1차 {tally['first_party']}, 제3자 SDK {tally['third_party_sdk']}, 추적 {tally['tracker']}, "
                 f"미분류 {tally['unknown']}, IP 리터럴 {tally['ip_literal']}" + (f", OS {tally['os_noise']}" if tally["os_noise"] else ""))
    lines.append(f"추적 목록 {'적용' if tracker else '미제공'}, 추적 도메인 접속 {len(trackers)}개, "
                 + ("앱의 선언 파일 미확인" if unread else f"NSPrivacyTrackingDomains 선언 {len(declared)}개"))
    inventory = {h: row for h, row in ((_norm_host(r.get("host")), r) for r in _safe_hosts(svc, run.selector))}
    ordered_hosts = sorted(classes, key=lambda h: (classes[h] in FIRST_PARTY_CLASSES, h))
    for host in ordered_hosts[: run.keep]:
        row = inventory.get(host) or {}
        flag = " 추적" + (f"({trackers[host]})" if trackers.get(host) not in (None, host) else "") if host in trackers else ""
        decl = (" 선언 미확인" if unread else " 선언됨" if _declared(host, declared) else " 미선언") if host in trackers else ""
        lines.append(f"[호스트] {host} 분류={classes[host]}{flag}{decl} ×{row.get('count', '-')}")
    if len(ordered_hosts) > run.keep:
        lines.append(f"[호스트] 외 {len(ordered_hosts) - run.keep}개 생략 (xraygun flows hosts 로 전체 확인)")
    is_tracking_verdict = ctx.item.id in TRACKING_VERDICT_ITEMS and ctx.target.platform == "ios"
    observed = [f for f in run.flows if _kind(f) != "tls_failed"]
    below_tracker = [f for f in run.below if not run.is_first_party(f) and not _declared(_host(f), declared)
                     and ((tracker and _tracker_name(tracker, _host(f))) or str(_get(f, "host_class") or "") == "tracker")]
    doubtful = {str(_get(f, "id")) for f in run.doubtful}
    low = [f for f in below_tracker if str(_get(f, "id")) in doubtful]
    contact = "추적 도메인 접속" if unread else "미선언 추적 도메인 접속"
    lines += run.excluded_line(contact, below_tracker)
    support = False
    if is_tracking_verdict and tracker and undeclared:
        status = "review"
        n = sum(_count(f) for f in run.flows if _host(f) in undeclared)
        summary = HOSTS_UNDECLARED.format(hosts=_join(undeclared, 4), n=n, state="앱의 선언 파일 미확인" if unread else "NSPrivacyTrackingDomains 미선언")
        shown = [f for f in run.flows if _host(f) in undeclared]
    elif consent_flows:
        status = "review"
        summary = HOSTS_CONSENT.format(n=counts["consent_before"], hosts=_join(sorted({_host(f) for f in consent_flows}), 4))
        shown = consent_flows
    elif is_tracking_verdict and tracker and low:
        status = "review"
        summary = HOSTS_LOW.format(what=contact, n=sum(_count(f) for f in low), hosts=_join(sorted({_host(f) for f in low})))
        shown = low
    elif is_tracking_verdict and tracker and not observed:
        status = "review"
        summary = HOSTS_UNOBSERVED.format(n=sum(_count(f) for f in run.flows), id=run.label)
        shown = run.flows
    elif is_tracking_verdict and tracker:
        status = "pass"
        gaps = run.capture_gaps(observed)
        support = bool(gaps)
        summary = HOSTS_SUPPORT.format(n=len(trackers), gaps=", ".join(gaps)) if gaps else HOSTS_PASS
        shown = [f for f in run.flows if _host(f) in trackers]
    else:
        status = "review"
        summary = HOSTS_REVIEW.format(n=len(classes), a=tally["first_party"], b=tally["third_party_sdk"], c=tally["unknown"],
                                      d=tally["ip_literal"])
        shown = [f for f in run.flows if classes.get(_host(f)) in ("unknown", "ip_literal", "tracker", "third_party_sdk")]
    lines.extend(run.flow_lines(shown))
    return run.result(status, summary, lines, flows=shown, counts=counts, hosts=list(classes), support=support)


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
        except (ValueError, RecursionError):
            value = None
        if value is not None:
            def walk(node: Any, depth: int) -> None:
                if isinstance(node, dict):
                    for k, v in node.items():
                        keys.append(str(k))
                        if depth < 3:
                            walk(v, depth + 1)
                elif isinstance(node, list) and depth < MAX_JSON_DEPTH:
                    for entry in node[:20]:
                        walk(entry, depth + 1)
            walk(value, 0)
        else:
            keys.extend(JSON_KEY_RX.findall(text))
    elif "=" in text:
        keys.extend(FORM_KEY_RX.findall(text))
    keys.extend(str(k) for k in body.get("preview_keys") or [])        # 원문 미리보기에서 긴 토큰에 밀려 잘린 키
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
    seconds = sum(_session_seconds(s, run.flows) for s in run.sessions) if run.sessions else _session_seconds(None, run.flows)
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
        status = "pass"                   # 보조 근거: 확인 통신이 있다는 것까지만 보이며 구버전 차단(강제성)은 응답 변조 시험이 정한다
        hosts = sorted({_host(f) for f, *_ in found})
        fields = list(dict.fromkeys(k for _f, req, _r in found for k in req)) or ["경로"]
        resp = list(dict.fromkeys(k for _f, _q, r in found for k in r)) or ["없음"]
        summary = UPDATE_PASS.format(n=sum(_count(f) for f, *_ in found), hosts=_join(hosts, 3), fields=_join(fields, 4), resp=_join(resp, 4))
        shown = [f for f, *_ in found]
        details = {str(_get(f, "id")): f"요청 필드 {_join(req, 4)} | 응답 필드 {_join(resp_, 4)}" for f, req, resp_ in found}
        lines.extend(run.flow_lines(shown, lambda f: details.get(str(_get(f, "id")), "")))
        return run.result(status, summary, lines, flows=shown, counts={"version_checks": len(found), "version_candidates": len(candidates),
                                                                    "session_seconds": seconds}, hosts=hosts, support=True)
    if seconds >= min_s:
        status, summary = absent_status, UPDATE_ABSENT.format(s=seconds)
    else:
        status, summary = "review", UPDATE_WAIT.format(s=seconds, min=min_s)
    gaps = run.capture_gaps([f for f in run.flows if _kind(f) != "tls_failed"])
    if gaps:
        lines.append(f"관측 부족: {', '.join(gaps)} → 주요 기능 수행 후 재평가")
    return run.result(status, summary, lines, flows=[], counts={"version_checks": 0, "version_candidates": 0, "session_seconds": seconds}, support=True)


__all__ = ["flow_cleartext", "flow_tls", "flow_pinning", "flow_sensitive", "flow_session", "flow_hosts", "flow_update", "_get_flows",
           "SKIP_DISABLED", "SKIP_WAITING", "ZERO_FLOWS"]
