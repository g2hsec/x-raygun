"""iOS 신뢰 저장소(TrustStore.sqlite3) 점검: 탈옥 기기에서 SSH 로 사본을 받아 프록시 CA 의 등록·전체 신뢰 여부를 판정 (읽기 전용).

근거 (Apple Security 오픈소스, macOS 11–15 배포본과 같은 배포 주기의 trust/trustd 소스; 사용자 문서는 docs/guide/ko/traffic.md):
- 위치: SecTrustStoreServer.c 의 kTrustStoreFileName "TrustStore.sqlite3" 을 SecCopyURLForFileInPrivateTrustdDirectory 로 연다
  (trustdFileLocations.m, 기기 기준 디렉터리 "/" + private/var/protected/ + trustd/private/). Security-59754(iOS 14 계열)부터
  /private/var/protected/trustd/private/TrustStore.sqlite3, 그 이전(Security-59306)은 키체인 디렉터리의 같은 이름 파일이며 14 계열
  첫 실행 때 _SecTrustStoreMigrateUserStore 가 새 위치로 옮긴 뒤 옛 파일을 삭제한다. rootless 탈옥(Dopamine·palera1n)은 탈옥 파일만
  /var/jb(→ /private/preboot/…/procursus)에 두므로 trustd 데이터 경로는 같다.
- 표 tsettings: Security-59306 계열 (sha1, subj, tset, data, PRIMARY KEY(sha1)), 59754–60420 계열 (sha256, subj, tset, data,
  PRIMARY KEY(sha256)), 61040 계열은 기능 플래그(_SecTrustStoreUsesUUIDEnabled)에 따라 sha256 키 또는 uuid 열 추가 형식
  (sha256, subj, tset, data, uuid, UNIQUE(sha256, uuid)), 61439 계열부터 uuid 형식 고정(구 행은 _trustd(uid 282) 의 UUID 로 이전).
  키 열은 인증서 DER 의 다이제스트(SecCertificateCopySHA256Digest), data 는 인증서 DER, subj 는 정규화 주체.
- tset: CFPropertyListCreateXMLData 로 기록한 CFArray (사전 하나는 배열로 감싸 저장). 조회 시 배열이 아니면 사용 제약 없음(NULL) →
  앵커 아님 (SecTrustStoreQueryCertificate).
- 평가 (trust/headers/SecTrustSettings.h, trust/trustd/SecPolicyServer.c): 자체 서명 인증서의 빈 배열은 모든 정책의 제약 없는 앵커
  (SecPVCIsAnchorPerConstraints). 비어 있지 않으면 사전을 순서대로 보고 정책·정책 문자열·키 용도 조건이 모두 맞는 첫 사전의
  kSecTrustSettingsResult 가 결과 (없거나 숫자가 아니면 TrustRoot=1). 자체 서명은 TrustRoot, 비자체 서명은 TrustAsRoot 일 때만 앵커,
  Deny(3) 는 명시적 불신, Unspecified(4)·Invalid(0) 는 앵커 아님. iOS 의 kSecTrustSettingsPolicy 값은 정책 OID 문자열이며
  kSecTrustSettingsApplication 은 iOS 에서 무시, kSecTrustSettingsPolicyOptions 가 있는 사전은 일치로 보지 않는다.
- 이 모듈은 앱 TLS 의 기본 평가(SecPolicyCreateSSL: OID 1.2.840.113635.100.1.3, 이름 sslServer) 기준으로 판정한다. 사용자 앵커
  출처(kSecUserAnchorSource)가 이 파일의 사용자 도메인이므로 전체 신뢰 = TLS 가로채기 인증서를 앱이 신뢰하는 상태.

실기기 미검증 (소스로 확인할 수 없는 부분): 설정 > 일반 > 정보 > 인증서 신뢰 설정 스위치가 기록하는 tset 값, uuid 열 값과 도메인
(mbr_uid_to_uuid) 의 기기별 대응, 탈옥 환경에서 데이터 볼트(trustd/private) 읽기 허용 여부, 원격 셸 PATH 와 scp·sftp-server 위치,
iOS 13 계열 이하의 기기 파일 경로.

SSH 전송: 시스템 ssh·scp 실행 파일만 사용 (비밀번호 미저장·미사용: BatchMode=yes, PreferredAuthentications=publickey, 키 파일 또는
에이전트). 호스트는 PROXY_HOST_RX 와 같은 형식만 허용(IPv6 리터럴 불가), 사용자·포트도 명령 문자열을 만들기 전에 검증한다. 호스트 키는
자동 수락하지 않는다 (명령행 StrictHostKeyChecking=yes 가 사용자 ssh 설정의 accept-new·no 를 덮어씀, known_hosts 미등록이면 진단 문구로
안내). 원격 쓰기·기기 설정 변경 명령은 보내지 않는다. 사본은 정확한 이름(주 파일·-wal·-journal)만 받고, 받는 동안 파일별 크기 상한을 넘으면
전송 프로세스를 멈춘다 (원격 cat 은 상한까지만 읽어 파일로 기록). 손상·악의적 사본(인증서·속성 목록 구조)은 해석 오류로 처리한다.
"""
from __future__ import annotations

import hashlib
import math
import os
import plistlib
import re
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid as uuidlib
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO

from .deviceproxy import (
    PROXY_HOST_RX,
    CaIdentity,
    ca_identity_from_bytes,
    fingerprint_display,
)

# ---------------------------------------------------------------------------- 상수 (Apple 소스 근거)

TRUST_STORE_PATH = "/private/var/protected/trustd/private/TrustStore.sqlite3"     # Security-59754 계열(iOS 14) 이후
TRUST_STORE_NAME = "TrustStore.sqlite3"
SIDE_SUFFIXES: tuple[str, ...] = ("-wal", "-journal")          # 사본 일관성: WAL·롤백 저널만 함께 사용 (-shm 은 로컬에서 재생성)
TSETTINGS = "tsettings"

SSL_POLICY_OID = "1.2.840.113635.100.1.3"                      # kSecPolicyAppleSSL (SecPolicy.list POLICYMACRO(SSL, 3, …))
SSL_SERVER_NAME = "sslServer"                                  # kSecPolicyNameSSLServer
SSL_CLIENT_NAME = "sslClient"                                  # kSecPolicyNameSSLClient

TS_POLICY = "kSecTrustSettingsPolicy"
TS_POLICY_NAME = "kSecTrustSettingsPolicyName"
TS_POLICY_STRING = "kSecTrustSettingsPolicyString"
TS_POLICY_OPTIONS = "kSecTrustSettingsPolicyOptions"
TS_KEY_USAGE = "kSecTrustSettingsKeyUsage"
TS_APPLICATION = "kSecTrustSettingsApplication"
TS_ALLOWED_ERROR = "kSecTrustSettingsAllowedError"
TS_RESULT = "kSecTrustSettingsResult"

RESULT_INVALID, RESULT_TRUST_ROOT, RESULT_TRUST_AS_ROOT, RESULT_DENY, RESULT_UNSPECIFIED = 0, 1, 2, 3, 4
RESULT_NAMES: dict[int, str] = {0: "Invalid", 1: "TrustRoot", 2: "TrustAsRoot", 3: "Deny", 4: "Unspecified"}
KEY_USE_ANY = 0xFFFFFFFF                                       # kSecTrustSettingsKeyUseAny
_SINT32 = (-(2 ** 31), 2 ** 31 - 1)

# 저장소 형식 (키 열 기준)
SCHEMA_SHA1, SCHEMA_SHA256, SCHEMA_SHA256_UUID = "sha1", "sha256", "sha256-uuid"
SCHEMA_KO: dict[str, str] = {
    SCHEMA_SHA1: "sha1 키 형식 (구형)",
    SCHEMA_SHA256: "sha256 키 형식",
    SCHEMA_SHA256_UUID: "sha256 키 + uuid 도메인 열 형식",
}

# 판정 상태: 등록·전체 신뢰 / 등록·전체 신뢰 아님 / 미등록
STATE_FULL, STATE_PARTIAL, STATE_ABSENT = "full", "partial", "absent"
STATE_KO: dict[str, str] = {STATE_FULL: "등록·전체 신뢰", STATE_PARTIAL: "등록·전체 신뢰 아님", STATE_ABSENT: "미등록"}
# TLS 서버 평가 결과 (행 단위)
OUTCOME_TRUST, OUTCOME_DENY, OUTCOME_UNSPECIFIED, OUTCOME_INVALID, OUTCOME_CONDITIONAL = (
    "trust", "deny", "unspecified", "invalid", "conditional")
OUTCOME_KO: dict[str, str] = {
    OUTCOME_TRUST: "TLS 앵커 (전체 신뢰)", OUTCOME_DENY: "명시적 불신 (Deny)", OUTCOME_UNSPECIFIED: "신뢰 미지정 (Unspecified)",
    OUTCOME_INVALID: "앵커 아님", OUTCOME_CONDITIONAL: "호스트·키 용도별 조건부 신뢰",
}
DETAIL_SHORT_KO: dict[str, str] = {OUTCOME_DENY: "명시적 불신", OUTCOME_UNSPECIFIED: "신뢰 미지정", OUTCOME_INVALID: "신뢰 설정 무효"}
# 상태 → 캡처 세션 ca_trust (DESIGN §6.7 표: iOS 전체 신뢰 = system 열, user 열은 Android NETWORK-05 전용)
CA_TRUST_FOR_STATE: dict[str, str] = {STATE_FULL: "system", STATE_PARTIAL: "none", STATE_ABSENT: "none"}

UNVERIFIED_NOTE = "참고: 사본 해석은 Apple trustd 신뢰 설정 평가 규칙 기준, 인증서 신뢰 설정 스위치가 기록하는 값과의 대응은 실기기 미검증"
LOCAL_COPY_MISSING = "신뢰 저장소 사본 파일 없음: {path} → 백업·파일 시스템 덤프에서 꺼낸 TrustStore.sqlite3 경로 확인 (디렉터리·장치 파일 불가)"
LOCAL_COPY_TOO_LARGE = "신뢰 저장소 사본 크기 상한({limit}) 초과: {path} → 다른 파일 지정 여부 확인"
LOCAL_COPY_UNREADABLE = "신뢰 저장소 사본 읽기 실패: {path} ({err}) → 파일 권한·경로 확인"
LOCAL_COPY_NOTE = "로컬 사본: 원본은 읽기만 하고 임시 디렉터리의 복사본으로 해석 (같은 디렉터리의 -wal·-journal 함께 사용)"
RECHECK_HINT = {"ssh": "xraygun ca check --ssh 재확인", "file": "새 사본으로 xraygun ca check --db 재확인"}
TRUST_STORE_PARSE_ERROR = "신뢰 저장소 사본 해석 실패: 비정상 행 구조 ({err}) → 사본 손상 가능, 기기 저장소 확인 또는 인증서 신뢰 설정 화면 수동 확인"
RECORD_HINT = "xraygun flows session update --ca-trust {trust}"
MANUAL_RECORD_HINT = "xraygun flows session update --ca-trust system|none"

MAX_STORE_BYTES = 32 * 1024 * 1024        # 사본 파일별 크기 상한 (일반적인 저장소는 수십 KB, -wal·-journal 도 같은 상한)
MAX_TSET_BYTES = 1024 * 1024
MAX_TSET_DEPTH = 32                        # tset 속성 목록 중첩 깊이 상한 (실제 값은 배열 → 사전 → 값, 3단계)
MAX_TSET_NODES = 10000                     # tset 속성 목록 값 개수 상한 (공유 참조 재방문 포함)
MAX_ROWS = 5000
DISPLAY_VALUE_MAX = 120                    # 제약 요약 줄에 싣는 값 길이 상한 (손상 사본의 거대 문자열 출력 방지)
STDERR_KEEP = 64 * 1024                    # 하위 프로세스 stderr 보관 상한 (진단 문구는 끝부분만 사용)

# ---------------------------------------------------------------------------- SSH 상수

SSH_DEFAULT_USER = "root"
SSH_DEFAULT_PORT = 22
SSH_CONNECT_TIMEOUT_S = 10
SSH_COMMAND_TIMEOUT_S = 60
SSH_USER_RX = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
SSH_TARGET_EXAMPLE = "root@192.168.0.20"
SSH_TARGET_FORMAT_ERROR = ("SSH 대상 형식 오류: [사용자@]호스트[:포트] (예: root@192.168.0.20, root@127.0.0.1:2222), 호스트는 영숫자·'-'·'.' 만 허용, "
                           "IPv6 리터럴 불가")
SSH_PORT_ERROR = "SSH 포트 범위 오류: {port} → 1–65535 정수"
SSH_USER_ERROR = "SSH 사용자 형식 오류: {user} → 영문자·숫자·'_'·'.'·'-' (첫 글자 영문자 또는 '_', 최대 32자)"
SSH_USER_CONFLICT = "SSH 사용자 불일치: --ssh 의 {a} 와 --ssh-user {b} → 한 곳에만 지정"
SSH_KEY_MISSING = "SSH 키 파일 없음: {path} → 개인 키 경로 확인 (비밀번호 인증 미사용, 키 파일 또는 ssh-agent 만 사용)"
LOCAL_TOOL_MISSING = ("{tool} 실행 파일 없음 → OpenSSH 클라이언트 설치 (Linux: openssh-client 패키지, macOS: 기본 포함, "
                      "Windows: 설정 > 시스템 > 선택적 기능 > OpenSSH 클라이언트)")
SSH_BIN_MISSING = LOCAL_TOOL_MISSING.format(tool="ssh")
SCP_FALLBACK_NOTE = "scp 전송 불가({why}) → ssh 원격 cat 으로 사본 수신"
SCP_RECHECK_NOTE = "scp 원격 와일드카드 결과 없음({why}) → ssh 원격 cat 으로 재확인"

# 실패 유형별 진단 문구 (관찰 사실 → 조치). {dest}=사용자@호스트:포트
SSH_FAILURE_KO: dict[str, str] = {
    "hostkey-changed": ("SSH 호스트 키 변경 감지 ({dest}) → 기기 재설치·주소 재할당 여부 확인 후 known_hosts 항목 정리 "
                        "(ssh-keygen -R {host})"),
    "hostkey": "SSH 호스트 키 미등록 ({dest}) → ssh -p {port} {user}@{host} 로 1회 접속해 지문 확인·등록 후 재실행 (자동 수락 미사용)",
    "auth": ("SSH 키 인증 실패 ({dest}) → --ssh-key 로 개인 키 지정 또는 ssh-add 로 에이전트 등록, 기기 authorized_keys 확인 "
             "(비밀번호 인증 미사용)"),
    "resolve": "SSH 호스트 이름 해석 실패 ({host}) → 기기 IP 주소 또는 ssh 설정의 Host 별칭 확인",
    "refused": "SSH 연결 거부 ({dest}) → 기기 SSH 서버 실행 여부·포트 확인 (USB 전송은 iproxy 2222 22 후 --ssh {user}@127.0.0.1:2222)",
    "timeout": "SSH 연결 시간 초과 ({dest}) → 기기 IP·동일 네트워크·방화벽 확인",
    "unreachable": "SSH 대상 도달 불가 ({dest}) → 기기 네트워크 연결·IP 주소 확인",
    "closed": "SSH 연결 종료 ({dest}) → 기기 SSH 서버 상태·동시 접속 제한 확인",
    "tool-missing": "기기 파일 전송 수단 없음 (scp·sftp-server·cat) → 기기 OpenSSH 패키지 설치 확인",
    "missing": ("기기에 신뢰 저장소 파일 없음 ({path}) → iOS 14 미만 기기는 다른 위치(실기기 미검증), iOS 14 이상에서 없으면 사용자 신뢰 "
                "설정 미생성 상태 → 인증서 신뢰 설정 화면 수동 확인 후 " + MANUAL_RECORD_HINT),
    "denied": ("기기 파일 읽기 거부 ({path}) → root 계정으로 재시도 (--ssh root@{host}), 데이터 볼트 보호(trustd 전용 권한)로 계속 거부되면 "
               "SSH 확인 불가 → 인증서 신뢰 설정 화면 수동 확인 후 " + MANUAL_RECORD_HINT),
    "too-large": "신뢰 저장소 사본 크기 상한({limit}) 초과 ({path}) → 기기 파일 확인",
    "command-timeout": "SSH 명령 시간 초과 ({timeout}초, {dest}) → 기기 응답·네트워크 상태 확인",
    "other": "SSH 명령 실패 (종료 코드 {rc}, {dest}) → {detail}",
}

# stderr 해석 순서 (앞쪽 우선). 원격 파일 오류는 경로·TrustStore 를 언급한 줄만 본다.
_SSH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hostkey-changed", re.compile(r"REMOTE HOST IDENTIFICATION HAS CHANGED|host key for .+ has changed", re.IGNORECASE)),
    ("hostkey", re.compile(r"Host key verification failed|No \S+ host key is known|host key is not known", re.IGNORECASE)),
    ("auth", re.compile(r"Permission denied \((?:publickey|password|keyboard-interactive|gssapi|hostbased)[^)]*\)|"
                        r"Too many authentication failures|Load key .+: (?:invalid format|incorrect passphrase)|"
                        r"Authentication failed|no mutual signature", re.IGNORECASE)),
    ("resolve", re.compile(r"Could not resolve hostname|Name or service not known|nodename nor servname|No such host is known|"
                           r"Temporary failure in name resolution", re.IGNORECASE)),
    ("refused", re.compile(r"Connection refused", re.IGNORECASE)),
    ("timeout", re.compile(r"Connection timed out|Operation timed out|connect to host .+ timed out", re.IGNORECASE)),
    ("unreachable", re.compile(r"No route to host|Network is unreachable|Host is down|Network is down", re.IGNORECASE)),
    ("tool-missing", re.compile(r"subsystem request failed|sftp-server|\bscp\b.*(?:command not found|not found)|"
                                r"command not found: (?:scp|cat)|\b(?:sh|bash|zsh|dash): (?:scp|cat): (?:command )?not found", re.IGNORECASE)),
    ("closed", re.compile(r"Connection closed by|Connection reset by|kex_exchange_identification|lost connection|"
                          r"Connection closed$", re.IGNORECASE)),
)
_REMOTE_FILE_MISSING = re.compile(r"No such file or directory|No match", re.IGNORECASE)
_REMOTE_FILE_DENIED = re.compile(r"Permission denied|Operation not permitted|not permitted|Sandbox", re.IGNORECASE)


class TrustStoreError(ValueError):
    """신뢰 저장소 사본 해석 실패 (한국어 문구)."""


class SshError(RuntimeError):
    """SSH 전송 실패. kind 는 SSH_FAILURE_KO 의 키, detail 은 원본 stderr 끝부분 (JSON·디버그용)."""

    def __init__(self, kind: str, message: str, *, detail: str = "", returncode: int | None = None) -> None:
        super().__init__(message)
        self.kind, self.detail, self.returncode = kind, detail, returncode


# ---------------------------------------------------------------------------- 순수 함수: 다이제스트·tset·평가

def ca_digests(identity_or_der: CaIdentity | bytes) -> dict[str, str]:
    """CA 인증서 DER 의 SHA-1·SHA-256 (소문자 16진수). tsettings 키 열(sha1 또는 sha256) 비교용."""
    der = identity_or_der.der if isinstance(identity_or_der, CaIdentity) else bytes(identity_or_der)
    if not der:
        raise ValueError("인증서 DER 없음")
    return {"sha1": hashlib.sha1(der, usedforsecurity=False).hexdigest(), "sha256": hashlib.sha256(der).hexdigest()}


@dataclass(frozen=True)
class TsetDecode:
    """tset 해석 결과: constraints 는 사전 목록(배열), 해석 불가·배열 아님이면 None 과 error 문구."""

    constraints: list[Any] | None
    error: str | None = None
    format: str | None = None          # "xml" | "binary"


def _plist_within_limits(value: Any, *, max_depth: int = MAX_TSET_DEPTH, max_nodes: int = MAX_TSET_NODES) -> bool:
    """속성 목록 값의 중첩 깊이·값 개수가 상한 안인지 (반복 순회, 공유 참조는 방문마다 계수 → 순환·지수 확장 구조도 상한에서 멈춤)."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    nodes = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes or depth > max_depth:
            return False
        if isinstance(item, dict):
            stack.extend((v, depth + 1) for v in item.values())
            stack.extend((k, depth + 1) for k in item)
        elif isinstance(item, (list, tuple)):
            stack.extend((v, depth + 1) for v in item)
    return True


def decode_tset(blob: Any) -> TsetDecode:
    """tset BLOB(CFPropertyList XML 또는 바이너리) → 사용 제약 배열. Apple 조회 경로와 같이 배열이 아니면 제약 없음(None)으로 본다.

    크기(1MB)·중첩 깊이(32)·값 개수(10000) 상한을 넘으면 해석하지 않는다: 손상·악의적 사본의 깊은 중첩·순환·공유 참조 확장이 이후 처리
    (JSON 변환·요약 문자열)에서 재귀 한도·시간을 소모하지 않게."""
    if blob is None or (isinstance(blob, (bytes, bytearray, memoryview, str)) and len(blob) == 0):
        return TsetDecode(None, "tset 비어 있음 → 사용 제약 없음(앵커 아님)")
    data = blob.encode("utf-8") if isinstance(blob, str) else bytes(blob)
    if len(data) > MAX_TSET_BYTES:
        return TsetDecode(None, f"tset 크기 상한({MAX_TSET_BYTES // 1024}KB) 초과 → 해석 생략")
    fmt = "binary" if data.startswith(b"bplist") else "xml"
    try:
        value = plistlib.loads(data)
    except Exception as e:  # noqa: BLE001 - plistlib 는 형식별로 다른 예외(InvalidFileException, ExpatError, ValueError, RecursionError)를 낸다
        return TsetDecode(None, f"tset 속성 목록 해석 실패 ({e.__class__.__name__}) → 사용 제약 없음(앵커 아님)", fmt)
    if not _plist_within_limits(value):
        return TsetDecode(None, f"tset 구조 상한(중첩 {MAX_TSET_DEPTH}단계·값 {MAX_TSET_NODES}개) 초과 → 해석 생략, 사용 제약 없음(앵커 아님)",
                          fmt)
    if not isinstance(value, list):
        return TsetDecode(None, f"tset 이 배열 아님({type(value).__name__}) → 사용 제약 없음(앵커 아님)", fmt)
    return TsetDecode(value, None, fmt)


def result_value(constraint: dict[str, Any]) -> int:
    """kSecTrustSettingsResult 값 (SecPVCGetTrustSettingsResult): 없음·숫자 아님·SInt32 손실 변환이면 TrustRoot(1)."""
    raw = constraint.get(TS_RESULT)
    if raw is None or isinstance(raw, bool):
        return RESULT_TRUST_ROOT
    if isinstance(raw, int):
        return raw if _SINT32[0] <= raw <= _SINT32[1] else RESULT_TRUST_ROOT
    if isinstance(raw, float):
        return int(raw) if raw.is_integer() and _SINT32[0] <= raw <= _SINT32[1] else RESULT_TRUST_ROOT
    return RESULT_TRUST_ROOT


def _policy_matches_ssl_server(oid: Any, name: Any) -> bool:
    """SecPVCContainsPolicy 를 TLS 서버 평가 정책(OID kSecPolicyAppleSSL, 이름 sslServer)에 적용."""
    oid_s = oid if isinstance(oid, str) else None
    name_s = name if isinstance(name, str) else None
    if oid_s is None and name_s is None:
        return False
    if oid is not None and name is not None:            # 이름·OID 둘 다 일치 (sslServer 이름 규칙 포함)
        return oid_s == SSL_POLICY_OID and name_s == SSL_SERVER_NAME
    if oid is not None:
        return oid_s == SSL_POLICY_OID
    return name_s == SSL_SERVER_NAME


def ssl_server_match(constraint: dict[str, Any]) -> str:
    """사전 하나가 임의 호스트의 TLS 서버 평가에 일치하는지 (SecPVCMeetsConstraint): 'yes' | 'no' | 'maybe'(호스트·키 용도에 따라 다름)."""
    if TS_POLICY_OPTIONS in constraint:                 # SecPVCContainsTrustSettingsPolicyOption 은 일치로 보지 않는다
        return "no"
    oid, name = constraint.get(TS_POLICY), constraint.get(TS_POLICY_NAME)
    has_policy = oid is not None or name is not None
    if has_policy and not _policy_matches_ssl_server(oid, name):
        return "no"
    maybe = False
    policy_string = constraint.get(TS_POLICY_STRING)
    if policy_string is not None:
        if not isinstance(policy_string, str) or not has_policy:   # 정책 없이 문자열만 있으면 policyIX=-1 → 불일치
            return "no"
        maybe = True                                   # SSL 호스트 이름 일치(대소문자 무시)일 때만
    key_usage = constraint.get(TS_KEY_USAGE)
    if key_usage is not None:
        if isinstance(key_usage, bool) or not isinstance(key_usage, int):
            return "no"
        if key_usage != KEY_USE_ANY:
            if (key_usage & 0xFFFFFFFF) == KEY_USE_ANY:     # SInt64 로 읽은 -1: 마스크 비교만 남고 전체 비트는 일치 불가
                return "no"
            maybe = True
    return "maybe" if maybe else "yes"


def _anchor_outcome(result: int, self_signed: bool) -> str:
    """SecPVCIsAnchorPerConstraints: 자체 서명+TrustRoot 또는 비자체 서명+TrustAsRoot → 앵커, Deny → 불신, 그 밖은 앵커 아님."""
    if (self_signed and result == RESULT_TRUST_ROOT) or (not self_signed and result == RESULT_TRUST_AS_ROOT):
        return OUTCOME_TRUST
    if result == RESULT_DENY:
        return OUTCOME_DENY
    if result == RESULT_UNSPECIFIED:
        return OUTCOME_UNSPECIFIED
    return OUTCOME_INVALID


@dataclass(frozen=True)
class TlsTrust:
    """사용 제약 배열의 TLS 서버 평가 결과. index 는 결정 사전 번호(0부터), conditional 은 호스트·키 용도 조건 사전 번호."""

    outcome: str
    reason: str
    index: int | None = None
    result: int | None = None
    conditional: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"outcome": self.outcome, "outcome_ko": OUTCOME_KO.get(self.outcome, self.outcome), "reason": self.reason,
                "index": self.index, "result": self.result,
                "result_name": RESULT_NAMES.get(self.result) if self.result is not None else None, "conditional": list(self.conditional)}


def _result_label(result: int | None) -> str:
    if result is None:
        return "-"
    return f"{RESULT_NAMES.get(result, '알 수 없는 값')}({result})"


def evaluate_tls_trust(constraints: list[Any] | None, *, self_signed: bool) -> TlsTrust:
    """사용 제약 배열 → 임의 호스트 TLS 서버 평가의 앵커 여부 (Apple trustd 규칙, 모듈 설명 참고)."""
    if constraints is None:
        return TlsTrust(OUTCOME_INVALID, "사용 제약 해석 불가 → trustd 가 앵커로 쓰지 않는 상태")
    if not constraints:
        if self_signed:
            return TlsTrust(OUTCOME_TRUST, "빈 배열 → 자체 서명 루트를 모든 정책에 신뢰 (제약 없는 앵커)", result=RESULT_TRUST_ROOT)
        return TlsTrust(OUTCOME_INVALID, "비자체 서명 인증서의 빈 배열 → TrustRoot 기본값이 비루트에 무효, 앵커 아님")
    conditional: list[int] = []
    cond_outcomes: set[str] = set()
    decisive: tuple[int, int, str] | None = None
    for index, constraint in enumerate(constraints):
        if not isinstance(constraint, dict):
            continue
        match = ssl_server_match(constraint)
        if match == "no":
            continue
        result = result_value(constraint)
        outcome = _anchor_outcome(result, self_signed)
        if match == "maybe":
            conditional.append(index)
            cond_outcomes.add(outcome)
            continue
        decisive = (index, result, outcome)
        break
    if decisive is None:
        generic, reason, d_index, d_result = (OUTCOME_INVALID, f"일치하는 제약 없음 (제약 {len(constraints)}개) → 앵커 아님", None, None)
    else:
        d_index, d_result, generic = decisive
        reason = (f"첫 일치 제약 #{d_index + 1} 결과 {_result_label(d_result)} → "
                  + {OUTCOME_TRUST: "TLS 앵커", OUTCOME_DENY: "명시적 불신", OUTCOME_UNSPECIFIED: "신뢰 미지정, 앵커 아님"}.get(generic, "앵커 아님"))
    if conditional and (cond_outcomes | {generic}) != {generic} and OUTCOME_TRUST in (cond_outcomes | {generic}):
        numbers = ", ".join(f"#{i + 1}" for i in conditional)
        return TlsTrust(OUTCOME_CONDITIONAL, f"호스트 이름·키 용도 조건 제약 {numbers} 의 결과가 일반 호스트와 다름 → 호스트별 신뢰 상이",
                        d_index, d_result, tuple(conditional))
    if conditional:
        numbers = ", ".join(f"#{i + 1}" for i in conditional)
        reason += (f" (조건부 제약 {numbers} 도 같은 판단)" if cond_outcomes == {generic}
                   else f" (조건부 제약 {numbers} 도 앵커 아님)")
    return TlsTrust(generic, reason, d_index, d_result, tuple(conditional))


CONSTRAINT_DEPTH_NOTE = "<중첩 상한 초과>"


def constraints_json(value: Any, *, _depth: int = 0) -> Any:
    """plist 값 → JSON 안전 값 (bytes → 16진수 문자열, datetime → ISO 문자열, 실수 NaN·무한대 → 문자열). 중첩이 MAX_TSET_DEPTH 를 넘는
    부분은 CONSTRAINT_DEPTH_NOTE 문자열로 바꾼다 (decode_tset 을 거치지 않은 값에도 재귀 한도 오류 없음)."""
    if _depth >= MAX_TSET_DEPTH:
        return CONSTRAINT_DEPTH_NOTE
    if isinstance(value, dict):
        return {str(k): constraints_json(v, _depth=_depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [constraints_json(v, _depth=_depth + 1) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, plistlib.UID):
        return int(value.data)
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return str(value)
    return value


def _short(value: Any, limit: int = DISPLAY_VALUE_MAX) -> str:
    """요약 줄용 값 표기 (길이 상한, 넘으면 앞부분 + …)."""
    text = value if isinstance(value, str) else repr(value) if isinstance(value, (bytes, bytearray)) else str(value)
    return text if len(text) <= limit else text[:limit] + "…"


def describe_constraint(constraint: Any) -> str:
    """사용 제약 사전 한 줄 요약 (정책·정책 문자열·키 용도·결과)."""
    if not isinstance(constraint, dict):
        return f"사전 아님({type(constraint).__name__})"
    parts: list[str] = []
    if constraint.get(TS_POLICY) is not None:
        oid = constraint.get(TS_POLICY)
        parts.append("정책 TLS(" + str(oid) + ")" if oid == SSL_POLICY_OID else f"정책 {_short(oid)}")
    if constraint.get(TS_POLICY_NAME) is not None:
        parts.append(f"정책 이름 {_short(constraint.get(TS_POLICY_NAME))}")
    if constraint.get(TS_POLICY_STRING) is not None:
        parts.append(f"호스트 {_short(constraint.get(TS_POLICY_STRING))}")
    if constraint.get(TS_KEY_USAGE) is not None:
        ku = constraint.get(TS_KEY_USAGE)
        parts.append("키 용도 전체" if ku == KEY_USE_ANY else f"키 용도 0x{int(ku) & 0xFFFFFFFF:x}" if isinstance(ku, int) else "키 용도 형식 오류")
    if TS_POLICY_OPTIONS in constraint:
        parts.append("정책 옵션")
    if constraint.get(TS_ALLOWED_ERROR) is not None:
        parts.append(f"허용 오류 {_short(constraint.get(TS_ALLOWED_ERROR))}")
    parts.append(f"결과 {_result_label(result_value(constraint))}" + ("" if TS_RESULT in constraint else " 기본값"))
    return ", ".join(parts) if parts else "제약 없음"


# ---------------------------------------------------------------------------- 순수 함수: 저장소 사본 읽기

@dataclass
class TrustRow:
    """tsettings 한 행. digest 는 키 열 값(16진수), uuid 는 uuid 열(정규 UUID 문자열, 빈 값은 '')."""

    digest: str
    subj: bytes
    tset: bytes | None
    data: bytes | None
    uuid: str | None = None
    rowid: int | None = None


@dataclass
class TrustStoreSnapshot:
    """사본 해석 결과: 형식(SCHEMA_*), 열 이름, 행(최대 MAX_ROWS), 전체 행 수."""

    schema: str
    columns: list[str]
    rows: list[TrustRow]
    total: int
    path: str = ""
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"schema": self.schema, "schema_ko": SCHEMA_KO.get(self.schema, self.schema), "columns": list(self.columns),
                "rows": self.total, "truncated": self.truncated}


def _hex(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    return str(value).strip().lower().replace(":", "")


def _uuid_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) == 16:
            return str(uuidlib.UUID(bytes=raw)).upper()
        return raw.hex()
    return str(value)


def _blob(value: Any) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    return None


def read_trust_store(path: str | os.PathLike[str]) -> TrustStoreSnapshot:
    """로컬 TrustStore.sqlite3 사본 → TrustStoreSnapshot. SQLite 가 아니거나 tsettings 형식이 아니면 TrustStoreError.

    사본 디렉터리에 -wal 이 있으면 SQLite 가 열 때 반영한다 (사본은 이 함수 전용이므로 읽기·쓰기로 연다). 연결은 반환 전에 닫는다
    (Windows 에서 임시 디렉터리 삭제가 막히지 않게)."""
    p = Path(path)
    if not p.is_file():
        raise TrustStoreError(f"신뢰 저장소 사본 없음: {p}")
    try:
        with closing(sqlite3.connect(str(p), timeout=5)) as conn:
            row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (TSETTINGS,)).fetchone()
            if row is None:
                raise TrustStoreError("tsettings 표 없음 → 신뢰 저장소 형식 아님 또는 미초기화 저장소")
            columns = [str(r[1]) for r in conn.execute(f"PRAGMA table_info({TSETTINGS})").fetchall()]
            lower = [c.lower() for c in columns]
            if "sha256" in lower:
                key = columns[lower.index("sha256")]
                schema = SCHEMA_SHA256_UUID if "uuid" in lower else SCHEMA_SHA256
            elif "sha1" in lower:
                key, schema = columns[lower.index("sha1")], SCHEMA_SHA1
            else:
                raise TrustStoreError(f"tsettings 열 구성 미확인: {', '.join(columns) or '열 없음'} → 지원 형식 sha1·sha256·sha256+uuid")

            def col(name: str) -> str:
                return f'"{columns[lower.index(name)]}"' if name in lower else "NULL"

            total = int(conn.execute(f"SELECT COUNT(*) FROM {TSETTINGS}").fetchone()[0])
            query = (f'SELECT rowid, "{key}", {col("subj")}, {col("tset")}, {col("data")}, {col("uuid")} FROM {TSETTINGS} '
                     f"ORDER BY rowid LIMIT {MAX_ROWS}")
            rows = [TrustRow(digest=_hex(r[1]), subj=_blob(r[2]) or b"", tset=_blob(r[3]), data=_blob(r[4]),
                             uuid=_uuid_text(r[5]) if schema == SCHEMA_SHA256_UUID else None, rowid=r[0])
                    for r in conn.execute(query).fetchall()]
    except TrustStoreError:
        raise
    except sqlite3.DatabaseError as e:
        raise TrustStoreError(f"신뢰 저장소 사본 해석 실패: SQLite 데이터베이스 아님 또는 손상 ({e})") from e
    return TrustStoreSnapshot(schema=schema, columns=columns, rows=rows, total=total, path=str(p), truncated=total > len(rows))


# ---------------------------------------------------------------------------- 순수 함수: 판정

def _row_cert(row: TrustRow) -> CaIdentity | None:
    """data 열의 인증서 (해석할 수 없으면 None). 다른 인증서 행의 손상·악의적 DER 이 판정 전체를 멈추지 않게 해석 오류는 모두 None."""
    if not row.data:
        return None
    try:
        return ca_identity_from_bytes(row.data)
    except Exception:  # noqa: BLE001 - 신뢰할 수 없는 사본의 행 (DER 해석기의 어떤 오류도 '인증서 아님'으로 처리)
        return None


def classify_trust(snapshot: TrustStoreSnapshot, identity: CaIdentity) -> dict[str, Any]:
    """저장소 사본에서 프록시 CA 의 상태: full(등록·전체 신뢰) | partial(등록·전체 신뢰 아님) | absent(미등록) 와 ca_trust 권고.

    일치 기준은 형식의 키 열(sha1 또는 sha256)과 CA DER 다이제스트, 또는 data 열의 DER 동일성. uuid 형식에서 같은 인증서의 행이 여러 개이고
    평가가 서로 다르면 도메인 대응이 실기기 미검증이므로 partial + ca_trust=unknown (판정 미확정)."""
    digests = ca_digests(identity)
    want = digests["sha1"] if snapshot.schema == SCHEMA_SHA1 else digests["sha256"]
    matches: list[dict[str, Any]] = []
    others: list[dict[str, Any]] = []
    for row in snapshot.rows:
        same = row.digest == want or (row.data is not None and row.data == identity.der)
        if not same:
            cert = _row_cert(row)
            if cert is not None and cert.subject == identity.subject and cert.sha256 != identity.sha256:
                others.append({"sha256": cert.sha256, "subject": cert.subject, "uuid": row.uuid})
            continue
        decoded = decode_tset(row.tset)
        tls = evaluate_tls_trust(decoded.constraints, self_signed=identity.self_signed)
        matches.append({"rowid": row.rowid, "digest": row.digest, "uuid": row.uuid, "tset_format": decoded.format,
                        "tset_error": decoded.error,
                        "constraints": constraints_json(decoded.constraints) if decoded.constraints is not None else None,
                        "constraint_lines": [describe_constraint(c) for c in (decoded.constraints or [])],
                        "tls": tls.to_dict()})
    detail: str
    if not matches:
        state, detail, ca_trust = STATE_ABSENT, "no-row", CA_TRUST_FOR_STATE[STATE_ABSENT]
    else:
        outcomes = {m["tls"]["outcome"] for m in matches}
        if len(outcomes) > 1:          # uuid 형식은 도메인별 행, 그 밖은 키 열·DER 로 따로 일치한 행 (손상·외부 도구 기록)
            state, ca_trust = STATE_PARTIAL, "unknown"
            detail = "uuid-conflict" if snapshot.schema == SCHEMA_SHA256_UUID else "row-conflict"
        else:
            outcome = outcomes.pop()
            if outcome == OUTCOME_TRUST:
                state, detail, ca_trust = STATE_FULL, OUTCOME_TRUST, CA_TRUST_FOR_STATE[STATE_FULL]
            elif outcome == OUTCOME_CONDITIONAL:
                state, detail, ca_trust = STATE_PARTIAL, OUTCOME_CONDITIONAL, "unknown"
            else:
                state, detail, ca_trust = STATE_PARTIAL, outcome, CA_TRUST_FOR_STATE[STATE_PARTIAL]
    return {"state": state, "state_ko": STATE_KO[state], "detail": detail, "ca_trust": ca_trust, "digests": digests,
            "self_signed": identity.self_signed, "matches": matches, "same_subject_other": others,
            "store": snapshot.to_dict()}


def judgement_line(result: dict[str, Any]) -> str:
    """판정 한 줄 '<관찰 사실> → <영향/판단>' (리포트·doctor 공용)."""
    state, detail = result.get("state"), result.get("detail")
    if state == STATE_FULL:
        return "iOS 신뢰 상태: 등록·전체 신뢰 → 프록시 CA 로 앱 TLS 가로채기 가능 (NETWORK-06 단계 조건)"
    if state == STATE_ABSENT:
        return "iOS 신뢰 상태: 미등록 → 사용자 신뢰 루트 아님, 앱 TLS 에서 미신뢰 (NETWORK-04 단계 조건)"
    if detail == "uuid-conflict":
        return "iOS 신뢰 상태: 같은 인증서의 uuid 별 신뢰 설정 상이 → 판정 미확정 (도메인 대응 실기기 미검증)"
    if detail == "row-conflict":
        return "iOS 신뢰 상태: 같은 인증서의 행별 신뢰 설정 상이 → 판정 미확정 (저장소 사본 확인)"
    if detail == OUTCOME_CONDITIONAL:
        return "iOS 신뢰 상태: 등록·호스트별 조건부 신뢰 → 판정 미확정 (인증서 신뢰 설정 화면 확인)"
    return (f"iOS 신뢰 상태: 등록·전체 신뢰 아님({DETAIL_SHORT_KO.get(str(detail), str(detail))}) → 앱 TLS 에서 미신뢰 "
            "(NETWORK-04 단계 조건)")


def next_step_line(result: dict[str, Any]) -> str | None:
    """전체 신뢰가 아닐 때 NETWORK-06 단계로 넘어가는 수동 절차 (Apple 안내 절차, 저장소 기록 형식과의 대응은 실기기 미검증). 그 밖은 None.
    재확인 명령은 판정 경로를 따른다 (--ssh: 같은 명령, --db: 새 사본으로)."""
    state, detail = result.get("state"), result.get("detail")
    recheck = RECHECK_HINT.get(str(result.get("method") or "ssh"), RECHECK_HINT["ssh"])
    if state == STATE_ABSENT:
        return ("NETWORK-06 단계 전환 시: CA 프로파일 설치(xraygun proxy guide --ios) → 설정 > 일반 > 정보 > 인증서 신뢰 설정에서 "
                f"루트 인증서 전체 신뢰 활성화 후 {recheck}")
    if state == STATE_PARTIAL and detail not in (OUTCOME_CONDITIONAL, "uuid-conflict", "row-conflict"):
        return f"NETWORK-06 단계 전환 시: 설정 > 일반 > 정보 > 인증서 신뢰 설정 → 루트 인증서 전체 신뢰 활성화 후 {recheck}"
    return None


def record_line(result: dict[str, Any]) -> str:
    """CA 신뢰 판정 줄 (Android ca check 와 같은 형식)."""
    trust = result.get("ca_trust")
    if trust in ("system", "none"):
        why = {"system": "iOS 전체 신뢰", "none": "전체 신뢰 아님" if result.get("state") == STATE_PARTIAL else "미등록"}[trust]
        return f"CA 신뢰 판정: ca_trust={trust} ({why}) → 캡처 세션 기록 ({RECORD_HINT.format(trust=trust)})"
    return f"CA 신뢰 판정: ca_trust=unknown (판정 미확정) → 기기 설정 확인 후 {MANUAL_RECORD_HINT}"


def result_lines(result: dict[str, Any], identity: CaIdentity) -> list[str]:
    """ios_ca_check 결과 → 출력 줄 (식별 → 사본 → 형식 → 등록 → 신뢰 설정 → 상태 → 판정 → 참고)."""
    digests = result.get("digests") or ca_digests(identity)
    lines = [f"프록시 CA 식별: SHA-1={fingerprint_display(digests['sha1'])}, SHA-256={fingerprint_display(digests['sha256'])}"]
    lines += identity.lines()[1:]
    if not identity.self_signed:
        lines.append("자체 서명 아님(주체·발급자 상이) → TrustAsRoot 결과만 앵커로 인정 (Apple 평가 규칙)")
    transfer = result.get("transfer") or {}
    if transfer:
        extra = ", ".join(x for x in ("WAL 포함" if "-wal" in (transfer.get("sidecars") or []) else "",
                                      "저널 포함" if "-journal" in (transfer.get("sidecars") or []) else "") if x)
        where = (f"로컬 파일 {result.get('source_path')}" if result.get("method") == "file"
                 else f"{(result.get('target') or {}).get('display')} {result.get('remote_path')}")
        lines.append(f"iOS 신뢰 저장소 사본: {where} ({transfer.get('method')}, {transfer.get('bytes')}바이트"
                     + (f", {extra}" if extra else "") + ")")
        for note in transfer.get("notes") or []:
            lines.append(note)
    store = result.get("store") or {}
    if store:
        lines.append(f"저장소 형식: tsettings({'·'.join(store.get('columns') or [])}) {store.get('schema_ko')}, 등록 인증서 "
                     f"{store.get('rows')}개" + (" (상위 행만 해석)" if store.get("truncated") else ""))
    matches = result.get("matches") or []
    if not matches:
        lines.append(f"프록시 CA 등록: 없음 (등록 인증서 {store.get('rows', 0)}개 중 일치 0개)")
    for i, m in enumerate(matches, 1):
        label = f"행 {i}/{len(matches)}" + (f", uuid {m['uuid'] or '빈 값'}" if m.get("uuid") is not None else "")
        lines.append(f"프록시 CA 등록: {label}")
        if m.get("tset_error"):
            lines.append(f"신뢰 설정: {m['tset_error']}")
        elif not m.get("constraint_lines"):
            lines.append("신뢰 설정: 빈 배열 (제약 없음)")
        else:
            for j, text in enumerate(m["constraint_lines"], 1):
                lines.append(f"신뢰 설정 제약 #{j}: {text}")
        lines.append(f"TLS 서버 평가: {m['tls']['reason']}")
    for other in result.get("same_subject_other") or []:
        lines.append(f"동일 주체의 다른 인증서 등록 (SHA-256 {fingerprint_display(other['sha256'])[:23]}…) → 프록시 CA 재생성 여부 확인")
    lines.append(judgement_line(result))
    step = next_step_line(result)
    if step:
        lines.append(step)
    lines.append(record_line(result))
    lines.append(UNVERIFIED_NOTE)
    return lines


# ---------------------------------------------------------------------------- SSH 대상·명령 (검증 후 조립)

@dataclass(frozen=True)
class SshTarget:
    """검증된 SSH 대상. key 는 절대 경로(없으면 ssh 설정·에이전트)."""

    host: str
    port: int = SSH_DEFAULT_PORT
    user: str = SSH_DEFAULT_USER
    key: str | None = None
    connect_timeout: int = SSH_CONNECT_TIMEOUT_S

    @property
    def destination(self) -> str:
        return f"{self.user}@{self.host}"

    @property
    def display(self) -> str:
        return f"{self.user}@{self.host}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        return {"user": self.user, "host": self.host, "port": self.port, "key": self.key, "display": self.display}


def parse_ssh_target(spec: str | None, *, user: str | None = None, key: str | None = None,
                     connect_timeout: int = SSH_CONNECT_TIMEOUT_S) -> SshTarget:
    """'[사용자@]호스트[:포트]' + --ssh-user/--ssh-key → SshTarget. 형식 오류는 ValueError (한국어 문구).

    호스트는 PROXY_HOST_RX(영숫자·'-'·'.', 첫 글자 영숫자 → 옵션 주입 불가), 사용자는 SSH_USER_RX, 포트는 1–65535. 키 파일은 존재하는
    일반 파일만 받고 내용은 읽지 않는다 (ssh -i 로 전달)."""
    text = str(spec or "").strip()
    if not text:
        raise ValueError(SSH_TARGET_FORMAT_ERROR)
    spec_user: str | None = None
    if "@" in text:
        spec_user, _sep, text = text.partition("@")
        if not spec_user or "@" in text:
            raise ValueError(SSH_TARGET_FORMAT_ERROR)
    host, port_text = text, ""
    if ":" in text:
        host, _sep, port_text = text.rpartition(":")
        if not port_text:
            raise ValueError(SSH_TARGET_FORMAT_ERROR)
    if not host or not PROXY_HOST_RX.match(host):
        raise ValueError(SSH_TARGET_FORMAT_ERROR)
    port = SSH_DEFAULT_PORT
    if port_text:
        if not port_text.isdigit():
            raise ValueError(SSH_PORT_ERROR.format(port=port_text))
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError(SSH_PORT_ERROR.format(port=port_text))
    explicit = str(user).strip() if user is not None and str(user).strip() else None
    if spec_user and explicit and spec_user != explicit:
        raise ValueError(SSH_USER_CONFLICT.format(a=spec_user, b=explicit))
    name = spec_user or explicit or SSH_DEFAULT_USER
    if not SSH_USER_RX.match(name):
        raise ValueError(SSH_USER_ERROR.format(user=name))
    key_path: str | None = None
    if key is not None and str(key).strip():
        kp = Path(str(key).strip()).expanduser()
        if not kp.is_file():
            raise ValueError(SSH_KEY_MISSING.format(path=kp))
        key_path = str(kp.resolve())
    return SshTarget(host=host, port=port, user=name, key=key_path, connect_timeout=int(connect_timeout))


def ssh_options(target: SshTarget) -> list[str]:
    """ssh·scp 공통 -o 옵션: 비대화형(BatchMode), 공개 키 인증만, 호스트 키 엄격 검사(StrictHostKeyChecking=yes: 명령행 값이 사용자
    ssh 설정 파일(ssh_config)의 accept-new·no 보다 우선 → 새 키 자동 수락 없음), 연결·무응답 시간 제한, 경고 배너 억제."""
    opts = ["-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"ConnectTimeout={int(target.connect_timeout)}", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            "-o", "LogLevel=ERROR"]
    if target.key:
        opts += ["-i", target.key, "-o", "IdentitiesOnly=yes"]
    return opts


def ssh_argv(target: SshTarget, remote_command: str, *, ssh: str = "ssh") -> list[str]:
    """원격 명령 실행 인자 (-T: 의사 터미널 없음 → 바이너리 출력 그대로)."""
    return [ssh, "-T", "-p", str(target.port), *ssh_options(target), "--", target.destination, remote_command]


def scp_argv(target: SshTarget, remote_spec: str | Sequence[str], local_dest: str = ".", *, scp: str = "scp") -> list[str]:
    """원격 → 로컬 복사 인자 (-q: 진행 표시 없음). remote_spec 은 원격 경로 하나 또는 여러 개 (같은 기기의 여러 파일을 한 번에)."""
    specs = [remote_spec] if isinstance(remote_spec, str) else list(remote_spec)
    return [scp, "-q", "-P", str(target.port), *ssh_options(target), "--", *(f"{target.destination}:{spec}" for spec in specs), local_dest]


def _size_label(n: int) -> str:
    return f"{n // (1024 * 1024)}MB" if n >= 1024 * 1024 else f"{max(n // 1024, 1)}KB"


def _tail(text: str, limit: int = 400) -> str:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    out = " / ".join(lines[-4:])
    return out[-limit:]


def classify_ssh_failure(returncode: int | None, stderr: str, target: SshTarget, *, path: str = TRUST_STORE_PATH) -> SshError:
    """ssh·scp 종료 코드와 stderr → SshError (유형별 한국어 진단). 원격 파일 오류는 경로·저장소 이름을 언급한 줄에서만 판단한다."""
    text = stderr or ""
    fmt = {"dest": target.display, "host": target.host, "port": target.port, "user": target.user, "path": path,
           "limit": _size_label(MAX_STORE_BYTES), "rc": returncode, "timeout": SSH_COMMAND_TIMEOUT_S}
    for kind, rx in _SSH_PATTERNS:
        if rx.search(text):
            return SshError(kind, SSH_FAILURE_KO[kind].format(**fmt), detail=_tail(text), returncode=returncode)
    file_lines = [ln for ln in text.splitlines() if TRUST_STORE_NAME in ln or path in ln or "trustd" in ln]
    for kind, rx in (("missing", _REMOTE_FILE_MISSING), ("denied", _REMOTE_FILE_DENIED)):
        if any(rx.search(ln) for ln in file_lines):
            return SshError(kind, SSH_FAILURE_KO[kind].format(**fmt), detail=_tail(text), returncode=returncode)
    detail = _tail(text) or "stderr 없음"
    return SshError("other", SSH_FAILURE_KO["other"].format(detail=detail, **{k: v for k, v in fmt.items() if k != "detail"}),
                    detail=_tail(text), returncode=returncode)


# ---------------------------------------------------------------------------- SSH 전송

@dataclass
class FetchResult:
    """신뢰 저장소 사본: path 는 해석할 로컬 주 파일, sidecars 는 함께 받은 접미사(-wal, -journal), method 는 scp | ssh-cat | file
    (file: --db 로컬 사본, remote_path 자리에 원본 경로)."""

    path: Path
    method: str
    size: int
    sha256: str
    remote_path: str = TRUST_STORE_PATH
    sidecars: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"method": self.method, "bytes": self.size, "sha256": self.sha256, "sidecars": list(self.sidecars),
                "notes": list(self.notes)}


class OutputLimitExceeded(RuntimeError):
    """하위 프로세스 출력(표준 출력 또는 감시 중인 내려받기 파일)이 크기 상한을 넘어 프로세스를 멈춤."""

    def __init__(self, size: int, limit: int) -> None:
        super().__init__(f"출력 크기 상한 초과 ({size} > {limit})")
        self.size, self.limit = size, limit


def _run_bounded(argv: Sequence[str], *, timeout: float, cwd: str | None = None, sink: BinaryIO | None = None, limit: int | None = None,
                 watch: Callable[[], int] | None = None, poll: float = 0.05) -> subprocess.CompletedProcess[bytes]:
    """하위 프로세스 실행 (stdout·stderr 바이트). 출력은 읽는 즉시 처리해 전체를 메모리에 모으지 않는다.

    - sink: 표준 출력을 이 파일 객체로 바로 기록 (CompletedProcess.stdout 은 b""). 없으면 메모리에 모은다.
    - limit: 표준 출력 누적 바이트(또는 watch() 값)가 넘으면 프로세스 그룹을 멈추고 OutputLimitExceeded.
    - watch: 실행 중 주기적으로 부르는 크기 함수 (scp 가 쓰는 로컬 파일 크기). limit 과 함께 쓴다.
    시간 초과 시 프로세스 그룹까지 종료하고 TimeoutExpired 를 다시 낸다 (scp 가 띄운 ssh 포함). stderr 는 끝부분 64KB 만 보관한다."""
    kwargs: dict[str, Any] = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "stdin": subprocess.DEVNULL, "cwd": cwd}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    elif sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(list(argv), **kwargs)
    chunks: list[bytes] = []
    err = bytearray()
    state = {"bytes": 0, "exceeded": False}

    def pump_out() -> None:
        stream = proc.stdout
        while stream is not None:
            chunk = stream.read1(65536)
            if not chunk:
                break
            if limit is not None and state["bytes"] + len(chunk) > limit:
                state["bytes"] += len(chunk)
                state["exceeded"] = True
                _kill_tree(proc)
                break
            state["bytes"] += len(chunk)
            if sink is not None:
                sink.write(chunk)
            else:
                chunks.append(chunk)

    def pump_err() -> None:
        stream = proc.stderr
        while stream is not None:
            chunk = stream.read1(65536)
            if not chunk:
                break
            err.extend(chunk)
            if len(err) > STDERR_KEEP:
                del err[:len(err) - STDERR_KEEP]

    readers = [threading.Thread(target=pump_out, daemon=True), threading.Thread(target=pump_err, daemon=True)]
    for reader in readers:
        reader.start()
    deadline = time.monotonic() + float(timeout)
    timed_out = False
    while True:
        try:
            proc.wait(timeout=poll)
            break
        except subprocess.TimeoutExpired:
            pass
        if state["exceeded"]:
            break
        if watch is not None and limit is not None:
            observed = int(watch())
            if observed > limit:
                state["bytes"], state["exceeded"] = observed, True
                _kill_tree(proc)
                break
        if time.monotonic() >= deadline:
            timed_out = True
            _kill_tree(proc)
            break
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    for reader in readers:
        reader.join(timeout=5)
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass
    if timed_out:
        raise subprocess.TimeoutExpired(proc.args, timeout, output=b"".join(chunks), stderr=bytes(err))
    if state["exceeded"]:
        raise OutputLimitExceeded(int(state["bytes"]), int(limit or 0))
    return subprocess.CompletedProcess(proc.args, proc.returncode, b"".join(chunks), bytes(err))


def _largest_file(directory: Path) -> int:
    """디렉터리 안 일반 파일 중 가장 큰 크기 (없으면 0). scp 내려받기 감시용."""
    best = 0
    try:
        for entry in os.scandir(directory):
            try:
                if entry.is_file(follow_symlinks=False):
                    # entry.stat() 은 Windows 에서 디렉터리 항목의 캐시 값이라 쓰는 중인 파일의 크기가 0 으로 남는다
                    best = max(best, os.stat(entry.path, follow_symlinks=False).st_size)
            except OSError:
                continue
    except OSError:
        return 0
    return best


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


class SshTransport:
    """시스템 ssh·scp 로 기기 파일을 읽는 전송 계층 (읽기 전용). 실행 파일은 호출 시점 PATH 에서 찾는다 (ssh/scp 인자로 고정 가능)."""

    def __init__(self, target: SshTarget, *, ssh: str | None = None, scp: str | None = None, timeout: float = SSH_COMMAND_TIMEOUT_S,
                 runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None) -> None:
        self.target = target
        self._ssh, self._scp = ssh, scp
        self.timeout = float(timeout)
        self._runner = runner or _run_bounded

    def _which(self, name: str, explicit: str | None) -> str | None:
        return explicit or shutil.which(name)

    def _execute(self, argv: list[str], *, cwd: str | None = None, too_large_path: str = TRUST_STORE_PATH,
                 **bounds: Any) -> subprocess.CompletedProcess[bytes]:
        """실행 + 실패 해석 공통: 시간 초과 → command-timeout, 실행 파일 없음 → tool-missing, 크기 상한 초과(bounds 의 sink·limit·watch,
        _run_bounded 인자) → too-large."""
        extra = {k: v for k, v in bounds.items() if v is not None}
        try:
            return self._runner(argv, timeout=self.timeout, cwd=cwd, **extra)
        except subprocess.TimeoutExpired as e:
            stderr = e.stderr.decode("utf-8", "replace") if isinstance(e.stderr, bytes) else str(e.stderr or "")
            fmt = {"timeout": int(self.timeout), "dest": self.target.display}
            raise SshError("command-timeout", SSH_FAILURE_KO["command-timeout"].format(**fmt), detail=_tail(stderr)) from None
        except OutputLimitExceeded as e:
            raise SshError("too-large", SSH_FAILURE_KO["too-large"].format(limit=_size_label(MAX_STORE_BYTES), path=too_large_path),
                           detail=str(e)) from None
        except FileNotFoundError as e:
            tool = Path(str(argv[0])).name or "ssh"
            raise SshError("tool-missing", LOCAL_TOOL_MISSING.format(tool=tool), detail=str(e)) from None

    def run(self, remote_command: str, *, sink: BinaryIO | None = None, limit: int | None = None,
            too_large_path: str = TRUST_STORE_PATH) -> subprocess.CompletedProcess[bytes]:
        """원격 명령 1회 실행 (실패 해석은 호출부). sink 가 있으면 표준 출력을 그 파일로 바로 기록하고 limit 바이트를 넘으면 멈춘다."""
        ssh = self._which("ssh", self._ssh)
        if not ssh:
            raise SshError("tool-missing", SSH_BIN_MISSING)
        return self._execute(ssh_argv(self.target, remote_command, ssh=ssh), sink=sink, limit=limit, too_large_path=too_large_path)

    def fetch_trust_store(self, dest_dir: str | os.PathLike[str], *, remote_path: str = TRUST_STORE_PATH) -> FetchResult:
        """기기 TrustStore.sqlite3(+ -wal·-journal)을 dest_dir 로 복사. 정확한 세 이름만 받는다 (와일드카드 없음: 같은 접두사의 다른 큰 파일을
        끌어오지 않음). scp(한 번에 세 경로)를 먼저 쓰고, 기기에 scp·sftp-server 가 없거나 로컬 scp 가 없으면 ssh 원격 cat 으로 받는다. scp 의
        주 파일 없음은 원격 cat 으로 다시 확인한 뒤 확정한다. 부속 파일이 없는 것(WAL 미사용 등)은 정상. 파일별 크기 상한(32MB)을 받는 동안
        감시해 넘으면 전송을 멈추고 too-large. -shm 은 받지 않는다 (SQLite 가 WAL 로 다시 만든다)."""
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        notes: list[str] = []
        scp = self._which("scp", self._scp)
        remotes = [remote_path] + [remote_path + suffix for suffix in SIDE_SUFFIXES]
        method = "scp"
        if scp:
            try:
                proc = self._execute(scp_argv(self.target, remotes, ".", scp=scp), cwd=str(dest), limit=MAX_STORE_BYTES,
                                     watch=lambda: _largest_file(dest), too_large_path=remote_path)
            except SshError as e:
                if e.kind != "too-large":
                    raise
                # 받는 동안 상한을 넘은 파일 (감시는 가장 큰 로컬 파일 기준) → 그 파일의 원격 경로로 진단
                local_names = [TRUST_STORE_NAME] + [TRUST_STORE_NAME + suffix for suffix in SIDE_SUFFIXES]
                sizes = [((dest / name).stat().st_size if (dest / name).is_file() else -1, remote) for name, remote in zip(local_names, remotes)]
                offender = max(sizes)[1] if max(sizes)[0] >= 0 else remote_path
                raise SshError("too-large", SSH_FAILURE_KO["too-large"].format(limit=_size_label(MAX_STORE_BYTES), path=offender),
                               detail=e.detail) from None
            main = dest / TRUST_STORE_NAME
            stderr = _decode(proc.stderr)
            if main.is_file() and proc.returncode != 0:
                # 주 파일은 받았고 부속 파일 일부만 실패: 부속 파일 없음은 정상, 그 밖의 실패만 최근 변경 누락 가능성으로 남긴다
                problems = [ln for ln in stderr.splitlines() if ln.strip() and not (
                    _REMOTE_FILE_MISSING.search(ln) and any(remote_path + suffix in ln for suffix in SIDE_SUFFIXES))]
                if problems:
                    notes.append(f"부속 파일 일부 복사 실패 ({_tail(chr(10).join(problems)) or '종료 코드 ' + str(proc.returncode)}) → "
                                 "최근 변경 누락 가능")
            elif not main.is_file():
                main_lines = "\n".join(ln for ln in stderr.splitlines() if not any(remote_path + suffix in ln for suffix in SIDE_SUFFIXES))
                err = classify_ssh_failure(proc.returncode, main_lines or stderr, self.target, path=remote_path)
                if proc.returncode == 0:
                    err = SshError("missing", SSH_FAILURE_KO["missing"].format(path=remote_path), detail=_tail(stderr))
                if err.kind not in ("tool-missing", "missing"):
                    raise err
                # 파일 없음은 원격 경로 해석(scp·SFTP 모드, 심볼릭 링크)에 따라 달라질 수 있어 확정하지 않고 원격 cat 으로 다시 확인한다
                template = SCP_FALLBACK_NOTE if err.kind == "tool-missing" else SCP_RECHECK_NOTE
                notes.append(template.format(why=err.detail or "원격 scp·sftp-server 없음"))
                method = "ssh-cat"
        else:
            notes.append(SCP_FALLBACK_NOTE.format(why="로컬 scp 실행 파일 없음"))
            method = "ssh-cat"
        if method == "ssh-cat":
            for leftover in dest.glob(TRUST_STORE_NAME + "*"):
                leftover.unlink()
            self._cat_fetch(dest, remote_path)
        main = dest / TRUST_STORE_NAME
        wanted = {TRUST_STORE_NAME} | {TRUST_STORE_NAME + s for s in SIDE_SUFFIXES}
        for extra in dest.glob(TRUST_STORE_NAME + "*"):
            if extra.name not in wanted and (extra.is_file() or extra.is_symlink()):
                extra.unlink()                   # 정확한 이름 외 사본(다른 시점의 -shm 등)은 해석에 쓰지 않는다
        for name, remote in zip([TRUST_STORE_NAME] + [TRUST_STORE_NAME + s for s in SIDE_SUFFIXES], remotes):
            local = dest / name
            if local.is_file() and local.stat().st_size > MAX_STORE_BYTES:
                raise SshError("too-large", SSH_FAILURE_KO["too-large"].format(limit=_size_label(MAX_STORE_BYTES), path=remote))
        size = main.stat().st_size
        sidecars = [s for s in SIDE_SUFFIXES if (dest / (TRUST_STORE_NAME + s)).is_file()]
        digest = hashlib.sha256(main.read_bytes()).hexdigest()
        return FetchResult(path=main, method=method, size=size, sha256=digest, remote_path=remote_path, sidecars=sidecars, notes=notes)

    def _cat_fetch(self, dest: Path, remote_path: str) -> None:
        """ssh 원격 cat: 주 파일은 필수, -wal·-journal 은 없으면 생략 (원격 셸 [ -e ] 검사 후 종료 코드 3). 출력은 파일별 상한(32MB)까지만
        읽어 바로 파일로 기록한다 (원격 파일 전체를 메모리에 모으지 않음, 넘으면 전송을 멈추고 too-large)."""
        main = dest / TRUST_STORE_NAME
        with open(main, "wb") as fo:
            proc = self.run("cat " + shlex.quote(remote_path), sink=fo, limit=MAX_STORE_BYTES, too_large_path=remote_path)
        if proc.returncode != 0:
            main.unlink(missing_ok=True)
            raise classify_ssh_failure(proc.returncode, _decode(proc.stderr), self.target, path=remote_path)
        for suffix in SIDE_SUFFIXES:
            quoted = shlex.quote(remote_path + suffix)
            local = dest / (TRUST_STORE_NAME + suffix)
            with open(local, "wb") as fo:
                side = self.run(f"if [ -e {quoted} ]; then cat {quoted}; else exit 3; fi", sink=fo, limit=MAX_STORE_BYTES,
                                too_large_path=remote_path + suffix)
            if side.returncode != 0:
                local.unlink(missing_ok=True)            # 부속 파일 없음(3)·읽기 실패: 주 파일만으로 해석


def _decode(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    return data.decode("utf-8", "replace")


# ---------------------------------------------------------------------------- 로컬 사본 (--db)

def _bounded_copy(src: Path, dst: Path, limit: int) -> int:
    """src 를 dst 로 복사 (limit 바이트 초과 시 TrustStoreError, 읽기 오류도 TrustStoreError) → 복사한 바이트 수."""
    total = 0
    try:
        with open(src, "rb") as fi, open(dst, "wb") as fo:
            while True:
                chunk = fi.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise TrustStoreError(LOCAL_COPY_TOO_LARGE.format(limit=_size_label(limit), path=src))
                fo.write(chunk)
    except OSError as e:
        raise TrustStoreError(LOCAL_COPY_UNREADABLE.format(path=src, err=e.strerror or type(e).__name__)) from e
    return total


def copy_local_trust_store(source: str | os.PathLike[str], dest_dir: str | os.PathLike[str]) -> FetchResult:
    """로컬 TrustStore.sqlite3 사본(백업·파일 시스템 덤프에서 꺼낸 파일, 이름 무관)과 같은 디렉터리의 '<이름>-wal'·'<이름>-journal' 을
    dest_dir 에 TrustStore.sqlite3(+ 접미사)로 복사 → FetchResult(method='file').

    원본은 읽기만 한다: SQLite 는 여는 파일을 쓰기로 열어 WAL 반영·-shm 생성으로 바꿀 수 있어 백업 사본을 보존하려고 복사본을 해석한다.
    정규 파일만 (디렉터리·장치 파일 거부), 파일별 크기 상한 MAX_STORE_BYTES (SSH 사본과 같음). -shm 은 쓰지 않는다 (SQLite 가 다시 만든다)."""
    src = Path(source).expanduser()
    if not src.is_file():
        raise TrustStoreError(LOCAL_COPY_MISSING.format(path=src))
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    size = _bounded_copy(src, dest / TRUST_STORE_NAME, MAX_STORE_BYTES)
    sidecars: list[str] = []
    for suffix in SIDE_SUFFIXES:
        side = Path(str(src) + suffix)
        if side.is_file():
            _bounded_copy(side, dest / (TRUST_STORE_NAME + suffix), MAX_STORE_BYTES)
            sidecars.append(suffix)
    main = dest / TRUST_STORE_NAME
    digest = hashlib.sha256(main.read_bytes()).hexdigest()
    return FetchResult(path=main, method="file", size=size, sha256=digest, remote_path=str(src), sidecars=sidecars, notes=[LOCAL_COPY_NOTE])


def _judge_copy(identity: CaIdentity, fetched: FetchResult) -> dict[str, Any]:
    """임시 디렉터리의 사본 해석·판정 (해석기 내부 오류도 한국어 해석 실패로, 추적 정보 출력 없음)."""
    try:
        snapshot = read_trust_store(fetched.path)
        return classify_trust(snapshot, identity)
    except (TrustStoreError, SshError):
        raise
    except Exception as e:                               # 신뢰할 수 없는 사본: 해석기 내부 오류도 한국어 해석 실패로
        raise TrustStoreError(TRUST_STORE_PARSE_ERROR.format(err=type(e).__name__)) from e


def _finish_result(result: dict[str, Any], identity: CaIdentity, fetched: FetchResult, fields: dict[str, Any]) -> dict[str, Any]:
    """판정 결과에 경로별 필드·식별·기록 명령·출력 줄을 더한다 (--ssh·--db 공용)."""
    identity_doc = identity.to_dict()
    identity_doc["sha1"] = result["digests"]["sha1"]
    trust = result["ca_trust"]
    result.update(fields)
    result.update({
        "transfer": fetched.to_dict(), "identity": identity_doc,
        "record_command": RECORD_HINT.format(trust=trust) if trust in ("system", "none") else MANUAL_RECORD_HINT,
    })
    try:
        result["lines"] = result_lines(result, identity)
    except Exception as e:                               # 요약 줄 조립 오류도 같은 해석 실패로
        raise TrustStoreError(TRUST_STORE_PARSE_ERROR.format(err=type(e).__name__)) from e
    return result


def ios_ca_check_file(identity: CaIdentity, source: str | os.PathLike[str]) -> dict[str, Any]:
    """로컬 TrustStore.sqlite3 사본(--db)으로 프록시 CA 의 상태를 판정한다 (SSH 없이). 반환 모양은 ios_ca_check 와 같고 method 'file',
    source_path(원본 경로), target·remote_path 없음. 사본 오류·해석 실패는 TrustStoreError."""
    with tempfile.TemporaryDirectory(prefix="xraygun-ios-ts-", ignore_cleanup_errors=True) as tmp:
        fetched = copy_local_trust_store(source, tmp)
        result = _judge_copy(identity, fetched)
    return _finish_result(result, identity, fetched, {"platform": "ios", "method": "file", "source_path": fetched.remote_path})


# ---------------------------------------------------------------------------- 통합: ca check --ssh

def ios_ca_check(identity: CaIdentity, target: SshTarget, *, transport: SshTransport | None = None,
                 remote_path: str = TRUST_STORE_PATH) -> dict[str, Any]:
    """SSH 로 기기 신뢰 저장소 사본을 받아 프록시 CA 의 상태를 판정한다 (사본은 임시 디렉터리에서 해석 후 삭제).

    반환: classify_trust 결과 + platform·method·target·remote_path·transfer·identity·record_command·lines. 전송 실패는 SshError,
    사본 해석 실패는 TrustStoreError."""
    transport = transport or SshTransport(target)
    with tempfile.TemporaryDirectory(prefix="xraygun-ios-ts-", ignore_cleanup_errors=True) as tmp:
        fetched = transport.fetch_trust_store(tmp, remote_path=remote_path)
        result = _judge_copy(identity, fetched)
    return _finish_result(result, identity, fetched, {"platform": "ios", "method": "ssh", "target": target.to_dict(), "remote_path": remote_path})


__all__ = [
    "CA_TRUST_FOR_STATE",
    "KEY_USE_ANY",
    "LOCAL_TOOL_MISSING",
    "MAX_STORE_BYTES",
    "MAX_TSET_DEPTH",
    "MAX_TSET_NODES",
    "OUTCOME_KO",
    "RESULT_NAMES",
    "SCHEMA_SHA1",
    "SCHEMA_SHA256",
    "SCHEMA_SHA256_UUID",
    "SSH_BIN_MISSING",
    "SSH_FAILURE_KO",
    "SSL_POLICY_OID",
    "SSL_SERVER_NAME",
    "STATE_ABSENT",
    "STATE_FULL",
    "STATE_KO",
    "STATE_PARTIAL",
    "TRUST_STORE_NAME",
    "TRUST_STORE_PARSE_ERROR",
    "TRUST_STORE_PATH",
    "UNVERIFIED_NOTE",
    "LOCAL_COPY_MISSING",
    "LOCAL_COPY_TOO_LARGE",
    "copy_local_trust_store",
    "ios_ca_check_file",
    "FetchResult",
    "OutputLimitExceeded",
    "SshError",
    "SshTarget",
    "SshTransport",
    "TlsTrust",
    "TrustRow",
    "TrustStoreError",
    "TrustStoreSnapshot",
    "TsetDecode",
    "ca_digests",
    "classify_ssh_failure",
    "classify_trust",
    "constraints_json",
    "decode_tset",
    "describe_constraint",
    "evaluate_tls_trust",
    "ios_ca_check",
    "judgement_line",
    "next_step_line",
    "parse_ssh_target",
    "read_trust_store",
    "record_line",
    "result_lines",
    "result_value",
    "scp_argv",
    "ssh_argv",
    "ssh_options",
    "ssl_server_match",
]
